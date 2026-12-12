"""Replay a pinned graph nomination into worker LLVM and packet-owned headers."""

from hashlib import sha256
import json
from pathlib import Path
from time import monotonic_ns

from compiler.command_evidence import executable, command, digest, write_json
from compiler.nfchain import ordered, pipeline, pipeline_binding, pipeline_keys
from compiler.nfchain.app_contract import TABLE_CAPACITIES
from compiler.resource_profile import validate_observed
from .prepare import KIND, candidate_row, graph_atoms, graph_handoffs, map_graph


WORKER_KIND = "nfchain-graph-worker-v2"


def _pinned(path, expected):
    if digest(path) != expected:
        raise ValueError(f"{Path(path).name} differs from the frozen graph nomination")
    return Path(path)


def _selection(plan, plan_sha256, candidate_id):
    plan = Path(plan)
    report = json.loads(_pinned(plan / "nominations.json", plan_sha256).read_bytes())
    if report.get("kind") != KIND:
        raise ValueError("expected a typed NFChain graph nomination")
    limits = report["resource_profile"]
    validate_observed(limits, limits["name"])
    source_sha256 = report["source_sha256"]
    table_profile, program = ordered.source_contract(source_sha256)
    if (report["table_profile"], report["program_contract"]) != (table_profile, program):
        raise ValueError("graph source program or table profile changed")
    _pinned(plan / "baseline.mlir", source_sha256)
    original = json.loads(_pinned(plan / "describe.stdout", report["source_descriptor_sha256"]).read_bytes())
    candidate = next((row for row in report["candidates"] if row["id"] == candidate_id), None)
    if candidate is None:
        raise ValueError("candidate is absent from the frozen graph nomination")
    cut = _pinned(plan / "cut.mlir", report["cut_sha256"])
    replicas = candidate["replicas"]
    if (candidate != candidate_row(source_sha256, limits["name"], report["graph"], replicas, candidate["stage_keys"])
            or not 2 <= len(replicas) <= limits["stages"] or sum(replicas) > limits["workers"]):
        raise ValueError("graph allocation differs from its frozen candidate identity")
    return report, original, candidate, cut


def _binding(report, original, candidate, mapped, description):
    limits = report["resource_profile"]
    replicas = candidate["replicas"]
    stages = description["ordered_stages"]
    ordered.validate_mapping(mapped, stages, replicas, atoms=graph_atoms(len(replicas)))
    normalized = [{**stage, "workers": [f"cu{index}"]} for index, stage in enumerate(stages, 1)]
    keys = pipeline_keys.partitioned_stage_keys(stages, replicas)
    if (sha256(ordered.encoded(normalized)).hexdigest() != candidate["graph"] or keys != candidate["stage_keys"]
            or description["globals"] != original["globals"]):
        raise ValueError("materialized graph, table schema or ownership changed")
    handoffs = graph_handoffs(stages)
    metadata = pipeline_binding.stage_metadata([stage["operations"] for stage in stages], stages)
    pipeline.check_payload_reads(ordered.unplaced_stage(original)["operations"])
    headers = pipeline_binding.worker_headers(replicas, TABLE_CAPACITIES[report["table_profile"]],
                                               limits["selector"], handoffs, metadata,
                                               keys if any(keys) else None)
    return stages, handoffs, metadata, headers


def materialize(plan, plan_sha256, candidate_id, output, *, compiler, buffer_checker,
                descriptor_tool, translator):
    started = monotonic_ns()
    report, original, candidate, cut = _selection(plan, plan_sha256, candidate_id)
    compiler, buffer_checker, descriptor_tool, translator = map(
        executable, (compiler, buffer_checker, descriptor_tool, translator))
    for key, path in (("compiler", compiler), ("buffers", buffer_checker), ("descriptor", descriptor_tool)):
        _pinned(path, report["tools_sha256"][key])
    translator_sha256 = digest(translator)
    output = Path(output).resolve()
    output.mkdir(parents=True)
    command(output, "buffers", [buffer_checker, str(cut)])
    mapped = map_graph(output, compiler, cut, candidate["replicas"])
    description = ordered.describe(output, "mapped-describe", descriptor_tool, mapped)
    stages, handoffs, metadata, headers = _binding(report, original, candidate, mapped, description)
    mapping_ns = monotonic_ns() - started
    started = monotonic_ns()
    lowered, generated = output / "lowered.mlir", output / "generated.ll"
    symbols = ",".join(stage["symbol"] for stage in stages)
    command(output, "lower", [compiler, str(mapped), "--ep2-lower-llvm=generate=raw inline=false network-order=true",
                               "--convert-cf-to-llvm", f"--symbol-privatize=exclude={symbols}", "--symbol-dce",
                               "-o", str(lowered)])
    command(output, "translate", [translator, "--mlir-to-llvmir", str(lowered), "-o", str(generated)])
    pipeline_binding.verify_worker_abi(generated, handoffs, stages, graph_symbols=True)
    _pinned(translator, translator_sha256)
    for name, text in headers.items():
        (output / name).write_text(text)
    result = dict(kind=WORKER_KIND, candidate=candidate, plan_sha256=plan_sha256,
                  source_sha256=report["source_sha256"], table_profile=report["table_profile"],
                  program_contract=report["program_contract"], handoffs=handoffs, stages=metadata,
                  tools_sha256=dict(report["tools_sha256"], translator=translator_sha256),
                  phases_ns=dict(mapping=mapping_ns, llvm=monotonic_ns() - started),
                  files_sha256={name: digest(output / name) for name in
                                ("generated.ll", "mapped.mlir", "mapped-describe.stdout", *headers)})
    write_json(output / "verification.json", result)
    return result


def bind(plan, selected, selected_sha256, directory, *, plan_sha256):
    """Check the frozen graph worker and derive the runtime binding."""
    selected = Path(selected)
    receipt = json.loads(_pinned(selected / "verification.json", selected_sha256).read_bytes())
    if receipt.get("kind") != WORKER_KIND or receipt["plan_sha256"] != plan_sha256:
        raise ValueError("expected a worker from the frozen graph nomination")
    report, original, candidate, _ = _selection(plan, plan_sha256, receipt["candidate"]["id"])
    pins = receipt["files_sha256"]
    generated, mapped, description = [
        _pinned(selected / name, pins[name]) for name in ("generated.ll", "mapped.mlir", "mapped-describe.stdout")]
    stages, handoffs, metadata, headers = _binding(
        report, original, candidate, mapped, json.loads(description.read_bytes()))
    pipeline_binding.verify_worker_abi(generated, handoffs, stages, graph_symbols=True)
    expected = dict(candidate=candidate, source_sha256=report["source_sha256"],
                    table_profile=report["table_profile"], program_contract=report["program_contract"],
                    handoffs=handoffs, stages=metadata)
    if (any(receipt.get(name) != value for name, value in expected.items())
            or any(receipt["tools_sha256"].get(name) != pin for name, pin in report["tools_sha256"].items())
            or any(_pinned(selected / name, pins[name]).read_text() != content
                   for name, content in headers.items())):
        raise ValueError("graph worker differs from the verified ABI or nomination")
    result = dict(expected, selected_sha256=selected_sha256, plan_sha256=plan_sha256,
                  resource_profile=report["resource_profile"]["name"],
                  files_sha256={name: pins[name] for name in (generated.name, *headers)})
    if result["program_contract"] is None:
        del result["program_contract"]
    directory = Path(directory)
    directory.mkdir(parents=True)
    for name, content in headers.items():
        (directory / name).write_text(content)
    return result
