"""Generate typed NFChain pipeline candidates and replay one compiler decision."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path
import re
import shutil
import time

from compiler.command_evidence import executable, command, digest, write_json
from compiler.nfchain import ordered, pipeline_keys
from compiler.resource_profile import DEFAULT, record


POLICY = "nfchain-ordered-pipeline-v1"
KEYED_POLICY = "nfchain-keyed-pipeline-v1"
FEATURES = ["stages", "workers", "peak_operations_per_worker", "peak_table_accesses_per_worker",
            "peak_packet_bytes_per_worker", "handoff_bytes"]
PAYLOAD_CALLEE = "@nfchain_payload_signature"
PAYLOAD_RUNTIME = "@__rt_nfchain_payload_signature"
PAYLOAD_READ = {"offset_bits": 150 * 8, "length": "to-frame-end"}
PAYLOAD_CALLS = {PAYLOAD_CALLEE: (PAYLOAD_RUNTIME, PAYLOAD_READ, "peak_payload_scans_per_worker")}


def event_creation(op):
    return op["name"] == "ep2.init" and any(info.get("event") is True for info in op["results"])


def check_payload_reads(operations):
    for op in operations:
        if op["name"] == "ep2.call":
            if (op.get("attributes", {}).get("callee") != PAYLOAD_CALLEE or op.get("packet_read") != PAYLOAD_READ
                    or "packet_buffer" in op or op["operands"] != [{"arg": 0}] or len(op["results"]) != 1
                    or op["results"][0].get("kind") != "integer" or op["results"][0].get("bits") != 32):
                raise ValueError("expected the typed payload signature on the original packet buffer")
        elif op["name"] == "ep2.extract_offset" or "packet_read" in op:
            raise ValueError("unsupported absolute packet read")


def stage_work(operations, active):
    return (active, sum("table_access" in op for op in operations),
            sum(op.get("packet_buffer", {}).get("record_width_bits", 0) / 8 for op in operations),
            Counter(op["attributes"]["callee"] for op in operations if op["name"] == "ep2.call"))


def active_operation(op):
    return (op["name"] not in ordered.REMATERIALIZE and not event_creation(op)
            and not op["event_dispatch"] and not op.get("is_terminator"))


def feature_vector(work, replicas, transferred, scanners):
    # operations, table accesses and packet bytes use the busiest stage
    peak = [max(stats[index] / copies for stats, copies in zip(work, replicas, strict=True))
            for index in range(3)]
    scans = [max(stats[3][name] / copies for stats, copies in zip(work, replicas, strict=True))
             for name in scanners]
    return [len(replicas), sum(replicas), *peak, transferred, *scans]


def catalog(descriptor, source_sha256):
    stage = ordered.unplaced_stage(descriptor)
    ops = stage["operations"]
    check_payload_reads(ops)
    callees = {op["attributes"]["callee"] for op in ops if op["name"] == "ep2.call"}
    scanners = [name for name in PAYLOAD_CALLS if name in callees]
    limits = record()
    accesses, written = defaultdict(list), set()
    terminal, dispatches = [], []
    for op in ops:
        if access := op.get("table_access"):
            accesses[access["table"]].append(op["id"])
            if access["kind"] == "update":
                written.add(access["table"])
        if event_creation(op):
            terminal.append(op)
        if op["event_dispatch"]:
            dispatches.append(op)
    if len(terminal) != 1 or len(dispatches) != 1 or not written:
        raise ValueError("expected one terminal dispatch and explicit mutable table effects")
    event, = terminal
    dispatch, = dispatches
    if ([field["kind"] for field in event["results"][0]["fields"]] != ["atom", "buffer"]
            or event["operands"][1:] != [{"arg": 0}]
            or dispatch["operands"] != [{"op": event["id"], "result": 0}]):
        raise ValueError("terminal dispatch must send the original packet descriptor")

    active = [0]
    for op in ops:
        active.append(active[-1] + active_operation(op))
    edges = {}
    for cut in range(1, event["id"] + 1):
        if active[cut] in (active[cut - 1], active[-1]):
            continue
        if any(accesses[table][0] < cut <= accesses[table][-1] for table in written):
            continue
        live = ordered.handoff(ops, stage["arguments"], cut)
        if live is not None:
            edges[cut] = live

    rows = []
    resolve = pipeline_keys.expressions(ops, ("packet",))
    for count in range(min(limits["stages"], limits["workers"])):
        for cuts in combinations(edges, count):
            bounds = (0, *cuts, len(ops))
            intervals = list(zip(bounds, bounds[1:]))
            if any(active[lo] == active[hi] for lo, hi in intervals):
                continue
            work = [stage_work(ops[lo:hi], active[hi] - active[lo]) for lo, hi in intervals]
            owners = [sorted(table for table in written if lo <= accesses[table][0] < hi)
                      for lo, hi in intervals]
            extra = limits["workers"] - len(intervals)
            route_keys = [pipeline_keys.stage_key(ops[lo:hi], resolve) if tables else None
                          for (lo, hi), tables in zip(intervals, owners, strict=True)]
            choices = [range(1, 2 + extra) if not tables or route else (1,)
                       for tables, route in zip(owners, route_keys, strict=True)]
            transferred = sum(ordered.record_bytes(field["type"]) for cut in cuts for field in edges[cut])
            for replicas in product(*choices):
                if sum(replicas) > limits["workers"]:
                    continue
                identity = dict(policy=POLICY, source_sha256=source_sha256, profile=DEFAULT,
                                cuts=list(cuts), replicas=list(replicas))
                keys = [route if copies > 1 else None for route, copies in zip(route_keys, replicas, strict=True)]
                route = {"stage_keys": keys} if any(keys) else {}
                if route:
                    identity.update(policy=KEYED_POLICY, **route)
                features = feature_vector(work, replicas, transferred, scanners)
                rows.append(dict(id=identity["policy"] + "-" + sha256(ordered.encoded(identity)).hexdigest(),
                                 cuts=list(cuts), replicas=list(replicas), mutable_tables=owners,
                                 features=features, **route))
    feature_names = [*FEATURES, *(PAYLOAD_CALLS[name][2] for name in scanners)]
    result = dict(policy=KEYED_POLICY, source_sha256=source_sha256, resource_profile=limits,
                  feature_names=feature_names, reference_id=rows[0]["id"], candidates=rows,
                  handoffs={str(cut): live for cut, live in edges.items()})
    return result


def checked_abi(path, handoffs, *, symbols=None):
    if symbols is None:
        names = tuple("__handler_NET_RECV" + (f"_{i}" if i else "") + "_process_packet"
                      for i in range(len(handoffs) + 1))
        symbol_pattern = r"__handler_NET_RECV(?:_\d+)?_process_packet"
    else:
        names = tuple(symbols)
        symbol_pattern = "|".join(map(re.escape, names))
    if len(names) != len(handoffs) + 1:
        raise ValueError("one handoff is required between each pair of worker symbols")
    text = path.read_text()
    lines = text.splitlines()
    for name, boundary in zip(names[1:], handoffs, strict=True):
        if lines.count(f"declare void @__wrapper__{name}({boundary['llvm_abi']})") != 1:
            raise ValueError("generated LLVM handoff ABI differs from the selected layout")
    definitions = re.findall(rf"^define void @({symbol_pattern})\(([^)]*)\)", text, re.MULTILINE)
    types = {name: ", ".join(arg.split()[0] for arg in args.split(", ")) for name, args in definitions}
    wanted = dict(zip(names, ["ptr", *(boundary["llvm_abi"] for boundary in handoffs)], strict=True))
    if len(definitions) != len(names) or types != wanted:
        raise ValueError("generated LLVM worker definitions differ from the selected layout")


def verify_payload_calls(ir, stages):
    expected = Counter((stage["symbol"], PAYLOAD_CALLS[op["attributes"]["callee"]][0])
                       for stage in stages for op in stage["operations"] if op["name"] == "ep2.call")
    symbols = "|".join(re.escape(spec[0]) for spec in PAYLOAD_CALLS.values())
    declare = re.compile(rf"declare i32 ({symbols})\(ptr\)")
    call = re.compile(rf"\s+%\d+ = call i32 ({symbols})\(ptr %\d+\)")
    observed, declarations = Counter(), Counter()
    function = None
    for line in ir.read_text().splitlines():
        if match := re.match(r"^define .*?@(\w+)\(", line):
            function = match[1]
        if line == "}":
            function = None
        if PAYLOAD_RUNTIME not in line:
            continue
        if match := declare.fullmatch(line):
            declarations[match[1]] += 1
        elif function and (match := call.fullmatch(line)):
            observed[function, match[1]] += 1
        else:
            raise ValueError("generated LLVM has a payload call outside the declared ABI")
    if observed != expected or declarations != Counter({symbol: 1 for _, symbol in expected}):
        raise ValueError("generated LLVM payload calls differ from the mapped stages")


def prepare(baseline, directory, *, descriptor_tool, splitter):
    descriptor_tool = executable(descriptor_tool)
    splitter = executable(splitter)
    started = time.monotonic_ns()
    contents = ordered.widen(baseline.read_bytes())
    directory.mkdir(parents=True, exist_ok=False)
    source = directory / "baseline.mlir"
    widened = directory / "widened.mlir"
    widened.write_bytes(contents)
    patch = Path(__file__).resolve().parents[1] / "fixtures/nfchain-payload-signature-v1/source.patch"
    command(directory, "classifier", ["patch", "--batch", "--forward", "-o", str(source),
                                       str(widened), str(patch)])
    ordered.source_contract(digest(source))
    command(directory, "unplaced", [splitter, str(source), "--check-input"])
    original = ordered.describe(directory, "describe", descriptor_tool, source)
    result = catalog(original, digest(source))
    write_json(directory / "catalog.json", result)
    write_json(directory / "preparation.json", dict(catalog_sha256=digest(directory / "catalog.json"),
               descriptor_sha256=digest(directory / "describe.stdout"), tool_sha256=digest(descriptor_tool),
               splitter_sha256=digest(splitter),
               prepare_ns=time.monotonic_ns() - started))
    return result


def check(plan, candidate, directory, *, descriptor_tool, splitter, compiler, translator):
    tools = {name: executable(path) for name, path in dict(descriptor=descriptor_tool, splitter=splitter,
             compiler=compiler, translator=translator).items()}
    pins = {name: digest(path) for name, path in tools.items()}
    preparation = json.loads((plan / "preparation.json").read_bytes())
    original_path = plan / "catalog.json"
    frozen = json.loads(original_path.read_bytes())
    if (digest(original_path) != preparation["catalog_sha256"]
            or pins["descriptor"] != preparation["tool_sha256"] or pins["splitter"] != preparation["splitter_sha256"]):
        raise ValueError("catalog or analysis tools differ from the prepared pipeline")
    directory.mkdir(parents=True, exist_ok=False)
    baseline = directory / "baseline.mlir"
    shutil.copyfile(plan / "baseline.mlir", baseline)
    phases = {}

    def step(label, tool, *args):
        started = time.monotonic_ns()
        result = command(directory, label, [tools[tool], *map(str, args)])
        phases[label] = time.monotonic_ns() - started
        return result

    step("unplaced", "splitter", baseline, "--check-input")
    original = json.loads(step("describe", "descriptor", baseline).stdout)
    started = time.monotonic_ns()
    admitted = catalog(original, digest(baseline))
    if (digest(directory / "describe.stdout") != preparation["descriptor_sha256"]
            or ordered.encoded(admitted) != ordered.encoded(frozen)):
        raise ValueError("pipeline catalog does not reproduce from its typed source")
    row = next((row for row in admitted["candidates"] if row["id"] == candidate), None)
    phases["catalog_check"] = time.monotonic_ns() - started
    if row is None:
        raise ValueError("select a candidate from the prepared pipeline catalog")
    cuts, replicas = row["cuts"], row["replicas"]
    fields = [admitted["handoffs"][str(cut)] for cut in cuts]
    mapped, stages = baseline, original["ordered_stages"]
    if cuts:
        split = step("split", "splitter", baseline, *cuts)
        expected = [[field["value"] for field in edge] for edge in fields]
        if json.loads(split.stderr) != (expected[0] if len(cuts) == 1 else expected):
            raise ValueError("materialized handoff uses different original source values")
        allocation = ",".join(map(str, replicas))
        mapped = directory / "mapped.mlir"
        step("map", "compiler", directory / "split.stdout", f"--ep2-pipeline-canon=rep={allocation}",
             "-canonicalize", "-cse", "-canonicalize", "-o", mapped)
        realized = json.loads(step("mapped-describe", "descriptor", mapped).stdout)
        stages = realized["ordered_stages"]
        ordered.validate_mapping(mapped, stages, replicas)
        ops = original["ordered_stages"][0]["operations"]
        bounds = (0, *cuts, len(ops))
        effects = [ordered.stage_effects(ops[lo:hi]) + ([("dispatch",)] if hi != len(ops) else [])
                   for lo, hi in zip(bounds, bounds[1:])]
        if (realized["globals"] != original["globals"]
                or [stage["arguments"] for stage in stages[1:]] != [[f["type"] for f in edge] for edge in fields]
                or [ordered.stage_effects(stage["operations"]) for stage in stages] != effects):
            raise ValueError("mapped globals, handoffs or ordered effects differ from the selected pipeline")
        pipeline_keys.verify(row, original["ordered_stages"][0]["operations"], stages, fields)

    entries = ",".join(stage["symbol"] for stage in stages)
    lowered, ir = directory / "lowered.mlir", directory / "generated.ll"
    step("lower", "compiler", mapped, "--ep2-lower-llvm=generate=raw inline=false network-order=true",
         "--convert-cf-to-llvm", f"--symbol-privatize=exclude={entries}", "--symbol-dce", "-o", lowered)
    step("translate", "translator", "--mlir-to-llvmir", lowered, "-o", ir)
    abi = [dict(llvm_abi=", ".join(f"i{f['type']['bits']}" if f["type"]["kind"] == "integer" else "ptr"
                                  for f in edge), arguments=edge) for edge in fields]
    checked_abi(ir, abi)
    verify_payload_calls(ir, stages)
    if ir.read_text().splitlines().count("declare void @__wrapper____handler_NET_SEND_net_send(ptr)") != 1:
        raise ValueError("lowered terminal dispatch differs from the packet egress ABI")
    if any(digest(path) != pins[name] for name, path in tools.items()):
        raise ValueError("compiler tools changed during selected pipeline build")
    result = dict(kind="nfchain-pipeline-compiler-witness-v1", candidate=row,
                  catalog_sha256=preparation["catalog_sha256"], tools_sha256=pins, handoffs=abi,
                  stages=stages, phases_ns=phases, files_sha256={p.name: digest(p) for p in directory.iterdir()})
    write_json(directory / "verification.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--descriptor", required=True)
    parser.add_argument("--splitter", required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.baseline, args.output, descriptor_tool=args.descriptor, splitter=args.splitter)
        print(f"Prepared {len(result['candidates'])} compiler candidates in {args.output}")
    except (OSError, ValueError) as error:
        parser.exit(2, f"NFChain pipeline failed with {error}\n")


if __name__ == "__main__":
    main()
