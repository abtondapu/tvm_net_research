"""Bind co-resident Alkali steering handlers using the checked ticket domains."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic_ns

from compiler.alkali_arm.replay import lower, mapped_selection, prove_worker_instances, read, select
from compiler.command_evidence import executable, command, digest, write_json
from compiler.steering import build, placement
from compiler.steering.cohort import population


HANDLERS = ("__handler_REQUEST_dispatch", "__handler_COMPLETION_complete")
EVENTS = ("REQUEST", "COMPLETION")
# the frontend retains a context argument that LLVM lowering removes
SOURCE_ROUTE_ARGUMENT = placement.PROOF["route_argument"] + 1
TABLE_KEYS = dict(queue_depths=SOURCE_ROUTE_ARGUMENT, ticket_domains=SOURCE_ROUTE_ARGUMENT,
                  tickets=placement.PROOF["ticket_argument"] + 1)


def owner_ranges(workers):
    if not 2 <= workers <= 4:
        raise ValueError("the steering worker runtime requires two to four dedicated owner lanes")
    width, extra = divmod(placement.SERVICES, workers)
    return "".join(str(lane) * (width + (lane < extra)) for lane in range(workers))


def bind(directory, native, workload, target, mapper, compiler, translator, cpus, cache_line_bytes):
    directory = directory.resolve()
    directory.mkdir(parents=True)
    start = monotonic_ns()
    admitted = placement.admitted_worker(native)
    verifier = Path(executable(str(native / "verify-steering")))
    native_build = read(native / "build.json")
    if (digest(verifier) != admitted["verifier_sha256"]
            or digest(native / "ownership.json") != native_build["ownership_sha256"]
            or native_build["worker_sha256"] != admitted["worker_sha256"]
            or set(native_build["sources"]) != set(build.SOURCES)
            or any(digest(native / name) != pin for name, pin in native_build["sources"].items())):
        raise ValueError("steering verifier or native build sources differ from the admitted worker")
    source = native / "input.mlir"
    source_pin = digest(source)
    worker = lower(directory, source, compiler, translator, build.LOWERING)
    if (digest(worker) != admitted["worker_sha256"] or
            json.loads(command(directory, "domain-proof", [str(verifier), str(worker)]).stdout) != placement.PROOF
            or digest(verifier) != admitted["verifier_sha256"] or digest(source) != source_pin):
        raise ValueError("exact pre-layout steering IR does not establish the checked ticket domains")
    domain = dict(schema="alkali-arm-owner-domain-v1", source_sha256=source_pin,
                  handlers=list(HANDLERS), route_argument=SOURCE_ROUTE_ARGUMENT,
                  domain_table="ticket_domains", table_keys=TABLE_KEYS)
    selected = directory / "selected"
    preparation_ns = monotonic_ns() - start
    selection = select(selected, source, target, mapper, owner_domain=domain)
    start = monotonic_ns()
    _, stages = mapped_selection(selected, co_resident=True)
    if (tuple(row["symbol"] for row in stages) != HANDLERS or tuple(row["event"] for row in stages) != EVENTS
            or any(row["generation"] != 1 or row["key_argument"] != SOURCE_ROUTE_ARGUMENT
                   or row["writable_tables"] != ["queue_depths", "tickets"] for row in stages)):
        raise ValueError("Alkali mapping differs from the two verified service entry handlers")
    roles = stages[0]["workers"]
    if roles != [f"cu{i}" for i in range(1, len(roles) + 1)]:
        raise ValueError("steering requires contiguous controller-relative role order")
    assignment = owner_ranges(len(roles))
    mapped = selected / "verification"
    mapped.mkdir()
    llvm = lower(mapped, selected / "mapped.mlir", compiler, translator, build.LOWERING)
    bodies = prove_worker_instances(llvm.read_text(), worker.read_text(), dict.fromkeys(HANDLERS, roles))
    data = workload.read_bytes()
    counts, unscoped = population(data)
    catalog = placement.catalog(native, sha256(data).hexdigest(), counts, unscoped, cpus, cache_line_bytes)
    # freeze an equal contiguous interval per owner. A cache line per depth row
    # and lead eight are the existing reference build/lead conventions
    stride, lookahead = cache_line_bytes, 8
    candidate = f"steering-{assignment}-d{stride}-p{lookahead}"
    layout = next((row for row in catalog["candidates"] if row["id"] == candidate), None)
    if not layout or layout["workers"] != len(roles) or data != workload.read_bytes():
        raise ValueError("selected ownership cannot be bound to the steering catalog and exact input")
    receipt = dict(kind="alkali-arm-steering-binding-v1", candidate_id=candidate, layout=layout,
                   selection_sha256=digest(selected / "selection.json"), owner_domain_sha256=digest(selected / "owner-domain.json"),
                   native_ownership_sha256=digest(native / "ownership.json"), worker_sha256=admitted["worker_sha256"],
                   mapped_llvm_sha256=digest(llvm), worker_body_sha256=bodies,
                   input_sha256=catalog["input_sha256"], cpu_allowance=catalog["cpu_allowance"], worker_roles=roles,
                   domain_proof_ns=preparation_ns, selection_ns=selection["selection_ns"],
                   lowering_and_binding_ns=monotonic_ns() - start)
    write_json(directory / "binding.json", receipt)
    return receipt


def verify_layout(binding, manifest):
    layout = binding["layout"]
    if (binding["kind"] != "alkali-arm-steering-binding-v1"
            or manifest["candidate_id"] != binding["candidate_id"]
            or manifest["assets"]["input.bin"]["sha256"] != binding["input_sha256"]
            or manifest["cpus"] != binding["cpu_allowance"][:layout["workers"] + 1]
            or any(manifest[key] != layout[key] for key in
                   ("assignment", "depth_stride_bytes", "lookahead", "owner_events"))):
        raise ValueError("steering deployment differs from the verified Arm binding")


def replay_deployment(binding, runner):
    """Pin a compiled binding to an initialized, verified SteeringReplay."""
    build_path = runner.arm / "build.json"
    build_pin = digest(build_path)
    build_receipt = read(build_path)
    manifest = runner.manifest(binding["candidate_id"])
    verify_layout(binding, manifest)
    stride = str(binding["layout"]["depth_stride_bytes"])
    if (binding["worker_sha256"] != runner.catalog["worker_sha256"]
            or binding["worker_sha256"] != build_receipt["worker_sha256"]
            or manifest["assets"]["forward.elf"]["sha256"] != build_receipt["binary_sha256"][stride]
            or manifest["workload_id"] != runner.workload_id or manifest["protocol_id"] != runner.protocol_id
            or digest(build_path) != build_pin):
        raise ValueError("steering runner, Arm executable or protocol differs from the bound worker")
    return dict(manifest=manifest, arm_build_sha256=build_pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    for name in ("native", "workload", "target"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("mapper", "compiler", "translator"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--cpu", dest="cpus", type=int, action="append", required=True)
    parser.add_argument("--cache-line-bytes", type=int, required=True)
    try:
        receipt = bind(**vars(parser.parse_args()))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Alkali steering failed with {error}\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
