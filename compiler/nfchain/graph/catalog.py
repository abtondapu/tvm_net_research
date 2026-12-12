"""Project frozen compiler graph shapes into the shared NFChain catalog."""

from hashlib import sha256
import json
from pathlib import Path

from compiler.command_evidence import digest
from compiler.nfchain import ordered, pipeline, pipeline_moves
from .prepare import KIND, allocations, candidate_row, graph_atoms, graph_handoffs, typed_stages


def combine(contiguous, plan, plan_sha256, descriptor_sha256):
    """Add graph moves and features while leaving the contiguous plan intact."""
    plan = Path(plan)
    raw = (plan / "nominations.json").read_bytes()
    report = json.loads(raw)
    if (sha256(raw).hexdigest() != plan_sha256 or report.get("kind") != KIND
            or report["source_sha256"] != contiguous["source_sha256"]
            or report["resource_profile"] != contiguous["resource_profile"]
            or report["source_descriptor_sha256"] != descriptor_sha256):
        raise ValueError("graph and contiguous plans require the same pinned source, descriptor and allowance")
    if (digest(plan / "baseline.mlir") != contiguous["source_sha256"]
            or digest(plan / "describe.stdout") != descriptor_sha256):
        raise ValueError("graph plan source or typed descriptor changed")
    original = json.loads((plan / "describe.stdout").read_bytes())
    scanners = [name for name, spec in pipeline.PAYLOAD_CALLS.items() if spec[2] in contiguous["feature_names"]]
    admitted, projected, shapes = [], [], {}
    shape = report["graph"]
    desc, mapped, cut = (plan / name for name in ("mapped-describe.stdout", "mapped.mlir", "cut.mlir"))
    description = json.loads(desc.read_bytes())
    count = len(description["ordered_stages"])
    if (digest(desc) != report["descriptor_sha256"] or digest(mapped) != report["mapped_sha256"]
            or digest(cut) != report["cut_sha256"]):
        raise ValueError("graph proposal differs from the frozen compiler outputs")
    stages = typed_stages(description, original, count)
    if sha256(ordered.encoded(stages)).hexdigest() != shape:
        raise ValueError("graph proposal differs from its typed shape")
    ordered.validate_mapping(mapped, stages, [1] * count, atoms=graph_atoms(count))
    handoffs = graph_handoffs(stages)
    edge_bytes = [sum(ordered.record_bytes(field["type"]) for field in edge["arguments"]) for edge in handoffs]
    operations = [stage["operations"] for stage in stages]
    shapes[shape] = (operations, edge_bytes)
    work = [pipeline.stage_work(ops, sum(map(pipeline.active_operation, ops))) for ops in operations]
    for replicas, keys in allocations(stages, report["resource_profile"]):
        candidate = candidate_row(contiguous["source_sha256"], report["resource_profile"]["name"],
                                  shape, replicas, keys)
        admitted.append(candidate)
        projected.append(dict(candidate, features=pipeline.feature_vector(work, replicas, sum(edge_bytes), scanners)))
    if not admitted or report["candidates"] != admitted:
        raise ValueError("graph candidates do not reproduce from the frozen typed shapes")
    search = pipeline_moves.search_catalog(dict(contiguous, graph_plan_sha256=plan_sha256,
                                                candidates=[*contiguous["candidates"], *projected]))
    return search, admitted, shapes
