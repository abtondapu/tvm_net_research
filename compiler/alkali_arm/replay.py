"""Bind a pinned Alkali Arm mapping to a verified software replay worker."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
from time import monotonic_ns

from compiler.command_evidence import executable, command, digest, write_json
from compiler.nfchain import ordered, pipeline
from compiler.nfchain.graph import materialize as graph_worker, prepare as graph_plan
from compiler.reassembly import build, placement

KIND = "alkali-arm-selection-v1"
WORKER = re.compile(r"^define [^\n]*?@([\w.$-]+)\([^\n]*\) [^{\n]*\{\n.*?^\}\n?", re.M | re.S)


def read(path):
    return json.loads(path.read_bytes())


def select(directory, ir, target, mapper, *, owner_domain=None, staged=False):
    directory = directory.resolve()
    directory.mkdir(parents=True)
    mapper = executable(mapper)
    shutil.copyfile(ir, directory / "source.mlir")
    shutil.copyfile(target, directory / "target.json")
    mapper_pin = digest(mapper)
    filenames = ["source.mlir", "target.json", "mapped.mlir", "mapping.stdout"]
    argv = [mapper, *(str(directory / name) for name in filenames[:3])]
    if owner_domain is not None:
        write_json(directory / "owner-domain.json", owner_domain)
        filenames.append("owner-domain.json")
        argv.extend(("--owner-domain", str(directory / "owner-domain.json")))
    if staged:
        argv.extend(("--inspect-cuts", "--unassigned-output", str(directory / "unassigned.mlir")))
        filenames.append("unassigned.mlir")
    start = monotonic_ns()
    command(directory, "mapping", argv, cwd=directory)
    elapsed = monotonic_ns() - start
    if digest(mapper) != mapper_pin:
        raise ValueError("Alkali mapper changed during selection")
    receipt = dict(kind=KIND, mapper_sha256=mapper_pin, selection_ns=elapsed,
                   files={name: digest(directory / name) for name in filenames})
    write_json(directory / "selection.json", receipt)
    return receipt


def mapped_selection(directory, *, co_resident=False, staged=False):
    receipt = read(directory / "selection.json")
    names = {"source.mlir", "target.json", "mapped.mlir", "mapping.stdout"}
    if co_resident:
        names.add("owner-domain.json")
    if staged:
        names.add("unassigned.mlir")
    if receipt.get("kind") != KIND or set(receipt["files"]) != names or any(
        digest(directory / name) != expected for name, expected in receipt["files"].items()
    ):
        raise ValueError("Alkali selection files no longer match their receipt")
    mapping = read(directory / "mapping.stdout")
    spec = read(directory / "target.json")
    stages = mapping["stages"]
    groups = [stage["workers"] for stage in stages]
    stages_used = 1 if co_resident else len(stages)
    if co_resident and (len(groups) < 2 or any(group != groups[0] for group in groups)):
        raise ValueError("co-resident handlers require the same ordered role vector")
    used = groups[0] if co_resident else [worker for group in groups for worker in group]
    if (mapping.get("schema") != "alkali-arm-mapping-v1" or not stages
            or mapping.get("co_resident", False) is not co_resident
            or stages_used > spec["max_stages"] or used != spec["workers"][:len(used)]
            or any(not stage["workers"] for stage in stages) or len(set(used)) != len(used)
            or not 0 <= mapping["bottleneck"] < stages_used):
        raise ValueError("Alkali mapping does not fit its declared worker roles")
    return receipt, stages


def worker_inventory(text):
    matches = list(WORKER.finditer(text))
    if len(matches) != len(re.findall(r"^define ", text, re.M)):
        raise ValueError("LLVM worker definitions did not match the supported ABI")
    functions = {
        match[1]: match[0].replace("@" + match[1] + "(", "@worker(", 1).strip()
        for match in matches
    }
    if len(functions) != len(matches):
        raise ValueError("duplicate LLVM worker symbols")
    declarations = [line for line in WORKER.sub("", text).splitlines()
                    if line and not line.startswith("; ModuleID =")]
    return functions, declarations


def prove_worker_instances(emitted, original, instances):
    reference, declarations = worker_inventory(original)
    mapped, actual_declarations = worker_inventory(emitted)
    expected = {copy: reference[symbol] for symbol, roles in instances.items() if symbol in reference
                for copy in (symbol, *(f"{symbol}_{name}" for name in roles))}
    if set(reference) != set(instances) or declarations != actual_declarations or expected != mapped:
        raise ValueError("mapped worker copies are not identical to the verified shared worker")
    return {symbol: sha256(body.encode()).hexdigest() for symbol, body in reference.items()}


def prove_shared_worker(emitted, original, symbol, instances):
    return prove_worker_instances(emitted, original, {symbol: instances})[symbol]


def lower(directory, ir, compiler, translator, flags):
    lowered, llvm = directory / "mapped-lowered.mlir", directory / "mapped.ll"
    command(directory, "lower", [executable(compiler), str(ir), *flags, "-o", str(lowered)])
    command(directory, "translate", [executable(translator), "--mlir-to-llvmir",
                                     str(lowered), "-o", str(llvm)])
    return llvm


def bind_rpc(directory, selected, native, placements, compiler, translator, *,
             depth, publish, retire, owner_major):
    receipt, stages = mapped_selection(selected)
    if len(stages) != 1 or stages[0]["generation"] != 1:
        raise ValueError("the RPC software backend supports one admission stage")
    stage = stages[0]
    facts = placement.FACTS
    owners = len(stage["workers"])
    if (stage["symbol"] != facts["worker"] or stage["event"] != "FRAGMENT"
            or stage["key_argument"] != facts["source_key_argument"]
            or stage["writable_tables"] != [facts["table"]]
            or digest(native / "input.mlir") != receipt["files"]["source.mlir"]):
        raise ValueError("mapping differs from the native-proved message owner contract")
    catalog = placement.read(placements, native)
    realized = [row for row in catalog["layouts"] if row["owners"] == owners
                and row["owner_major"] == owner_major]
    if len(realized) != 1:
        raise ValueError("no verified RPC executable placement for the selected worker roles")
    if (type(depth) is not int or depth not in placement.DEPTHS or any(
            type(width) is not int or width not in placement.WIDTHS for width in (publish, retire)
    )):
        raise ValueError("explicit queue policy is outside the RPC replay catalog")
    directory = directory.resolve()
    directory.mkdir(parents=True)
    start = monotonic_ns()
    llvm = lower(directory, selected.resolve() / "mapped.mlir", compiler, translator, build.LOWERING)
    body = prove_shared_worker(llvm.read_text(), (native / "admit.ll").read_text(),
                               stage["symbol"], stage["workers"])
    layout = realized[0]
    result = dict(kind="alkali-arm-rpc-binding-v1", selection_sha256=digest(selected / "selection.json"),
                  worker_body_sha256=body, mapped_llvm_sha256=digest(llvm),
                  original_llvm_sha256=digest(native / "admit.ll"), placement=layout,
                  placement_catalog_sha256=digest(placements / "placements.json"),
                  owners=owners, worker_roles=stage["workers"], key_argument=stage["key_argument"],
                  runtime=dict(queue_depth=depth, publish=publish, retire=retire,
                               descriptor_order="owner-major" if owner_major else "logical"),
                  candidate_id=f"{layout['id']}-q{depth}-p{publish}-r{retire}",
                  lowering_and_binding_ns=monotonic_ns() - start)
    write_json(directory / "binding.json", result)
    return result


def verify_rpc_deployment(binding, manifest):
    """Check which prepared compiled RPC deployment can realize this binding."""
    policy = binding["runtime"]
    expected = [binding["owners"], policy["queue_depth"], policy["publish"], policy["retire"]]
    owner_major = binding["placement"]["owner_major"]
    if (binding["kind"] != "alkali-arm-rpc-binding-v1"
            or manifest["candidate_id"] != binding["candidate_id"]
            or manifest["worker_sha256"] != binding["original_llvm_sha256"]
            or manifest["placement_id"] != binding["placement"]["id"]
            or manifest["owner_major"] != owner_major
            or policy["descriptor_order"] != ("owner-major" if owner_major else "logical")
            or manifest["layout"] != expected
            or len(manifest["cpus"]) != len(binding["worker_roles"]) + 1):
        raise ValueError("compiled RPC deployment differs from the Arm binding")


def bind_nfchain(directory, selected, plan, tools):
    receipt, stages = mapped_selection(selected)
    if (len(stages) != 1 or stages[0]["generation"] != 1 or stages[0]["workers"] != ["cu1"]
            or stages[0]["event"] != "NET_RECV"):
        raise ValueError("the current NFChain adapter verifies a single selected raw ingress owner")
    if digest(plan / "baseline.mlir") != receipt["files"]["source.mlir"]:
        raise ValueError("selected NFChain IR differs from the prepared compiler input")
    catalog = read(plan / "catalog.json")
    one, = [row for row in catalog["candidates"] if not row["cuts"] and row["replicas"] == [1]]
    mapped = selected.resolve() / "mapped.mlir"
    directory = directory.resolve()
    directory.mkdir(parents=True)
    start = monotonic_ns()
    typed = ordered.describe(directory, "selected-describe", executable(tools["descriptor_tool"]), mapped)
    mapped_stage, = typed["ordered_stages"]
    original = read(plan / "describe.stdout")
    original_stage, = original["ordered_stages"]
    if (mapped_stage["workers"] != stages[0]["workers"] or mapped_stage["symbol"] != stages[0]["symbol"]
            or {**mapped_stage, "workers": original_stage["workers"]} != original_stage
            or typed["globals"] != original["globals"]
            or one["mutable_tables"] != [stages[0]["writable_tables"]]):
        raise ValueError("mapped NFChain effects, handler, or state owner differ")
    symbol = mapped_stage["symbol"]
    flags = ("--ep2-lower-llvm=generate=raw inline=false network-order=true",
             "--convert-cf-to-llvm", f"--symbol-privatize=exclude={symbol}", "--symbol-dce")
    llvm = lower(directory, mapped, tools["compiler"], tools["translator"], flags)
    worker = directory / "checked"
    pipeline.check(plan, one["id"], worker, **tools)
    if worker_inventory(llvm.read_text()) != worker_inventory((worker / "generated.ll").read_text()):
        raise ValueError("selected NFChain LLVM differs from the exact supported serial worker")
    result = dict(kind="alkali-arm-nfchain-binding-v1", candidate_id=one["id"],
                  selection_sha256=digest(selected / "selection.json"), worker_roles=stages[0]["workers"],
                  catalog_sha256=digest(plan / "catalog.json"),
                  worker_receipt_sha256=digest(worker / "verification.json"),
                  worker_sha256=digest(worker / "generated.ll"),
                  lowering_and_binding_ns=monotonic_ns() - start)
    write_json(directory / "binding.json", result)
    return result


def compile_nfchain(directory, plan, target, mapper, tools, buffer_checker):
    """Run the common mapper and bind its selected NFChain worker layout."""
    directory.mkdir()
    started = monotonic_ns()
    baseline = plan / "baseline.mlir"
    values = directory / "values.mlir"
    command(directory, "value-mode", [executable(tools["compiler"]), str(baseline), "--ep2-buffer-to-value",
                                      "-canonicalize", "-cse", "-canonicalize", "-o", str(values)])
    selected = directory / "selection"
    select(selected, values, target, mapper, staged=True)
    _, stages = mapped_selection(selected, staged=True)
    if len(stages) == 1:
        serial = directory / "serial-selection"
        select(serial, baseline, target, mapper)
        return bind_nfchain(directory / "binding", serial, plan, tools), monotonic_ns() - started

    graph = directory / "graph"
    workers = [stage["workers"] for stage in stages]
    candidate = graph_plan.prepare(baseline, selected / "mapped.mlir", selected / "unassigned.mlir", workers, graph,
        compiler=tools["compiler"], buffer_checker=buffer_checker, descriptor_tool=tools["descriptor_tool"])
    nomination = digest(graph / "nominations.json")
    witness = graph_worker.materialize(graph, nomination, candidate, directory / "binding/checked",
        compiler=tools["compiler"], buffer_checker=buffer_checker, descriptor_tool=tools["descriptor_tool"],
        translator=tools["translator"])
    binding = dict(kind="alkali-arm-nfchain-graph-binding-v1", candidate_id=candidate, stage_workers=workers,
                   selection_sha256=digest(selected / "selection.json"), catalog_sha256=digest(plan / "catalog.json"),
                   graph_plan_sha256=nomination, worker_sha256=witness["files_sha256"]["generated.ll"],
                   worker_receipt_sha256=digest(directory / "binding/checked/verification.json"))
    write_json(directory / "binding/binding.json", binding)
    return binding, monotonic_ns() - started


def verify_nfchain_binding(directory, plan):
    binding_dir = directory / "binding"
    binding = read(binding_dir / "binding.json")
    staged = "graph_plan_sha256" in binding
    selected = directory / ("selection" if staged else "serial-selection")
    receipt, stages = mapped_selection(selected, staged=staged)
    worker = binding_dir / "checked"
    witness = read(worker / "verification.json")
    if (binding["catalog_sha256"] != digest(plan / "catalog.json")
            or binding["selection_sha256"] != digest(selected / "selection.json")
            or binding["worker_receipt_sha256"] != digest(worker / "verification.json")
            or binding["worker_sha256"] != digest(worker / "generated.ll")
            or witness["files_sha256"]["generated.ll"] != binding["worker_sha256"]
            or binding["candidate_id"] != witness["candidate"]["id"]):
        raise ValueError("Alkali NFChain binding differs from the prepared catalog or worker")
    if staged:
        graph = directory / "graph"
        nomination = read(graph / "nominations.json")
        if (binding["kind"] != "alkali-arm-nfchain-graph-binding-v1"
                or binding["graph_plan_sha256"] != digest(graph / "nominations.json")
                or witness["plan_sha256"] != binding["graph_plan_sha256"]
                or nomination["source_sha256"] != digest(plan / "baseline.mlir")
                or nomination["cut_sha256"] != receipt["files"]["unassigned.mlir"]
                or receipt["files"]["source.mlir"] != digest(directory / "values.mlir")
                or binding["stage_workers"] != [stage["workers"] for stage in stages]
                or list(map(len, binding["stage_workers"])) != witness["candidate"]["replicas"]):
            raise ValueError("Alkali NFChain staged worker differs from the chosen graph")
    elif (binding["kind"] != "alkali-arm-nfchain-binding-v1"
            or receipt["files"]["source.mlir"] != digest(plan / "baseline.mlir")
            or witness["catalog_sha256"] != binding["catalog_sha256"]
            or [binding["worker_roles"]] != [stage["workers"] for stage in stages]):
        raise ValueError("Alkali NFChain binding differs from the prepared program or worker")
    return binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    selection = sub.add_parser("select")
    selection.add_argument("directory", type=Path)
    selection.add_argument("--ir", type=Path, required=True)
    selection.add_argument("--target", type=Path, required=True)
    selection.add_argument("--mapper", required=True)
    rpc = sub.add_parser("bind-rpc")
    rpc.add_argument("directory", type=Path)
    for name in ("selected", "native", "placements"):
        rpc.add_argument("--" + name, type=Path, required=True)
    for name in ("compiler", "translator"):
        rpc.add_argument("--" + name, required=True)
    for name in ("depth", "publish", "retire"):
        rpc.add_argument("--" + name, type=int, required=True)
    rpc.add_argument("--owner-major", action="store_true")
    args = vars(parser.parse_args())
    mode = args.pop("mode")
    try:
        if mode == "select":
            result = select(**args)
        else:
            result = bind_rpc(**args)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Alkali Arm failed with {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
