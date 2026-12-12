"""Rank generated NFChain layouts using independently measured primitive costs."""

from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from compiler import resource_profile as profiles
from compiler.command_evidence import executable, command, digest
from compiler.dpdk.contract import mixed_radix_worker_calls
from compiler.nfchain import ordered, pipeline, pipeline_binding, pipeline_runtime
from compiler.nfchain.app_contract import PAYLOAD_SIGNATURE_SOURCES, SOURCE_NAMES
from compiler.nfchain.contract import TABLE_SCHEMAS
from compiler.nfchain.graph import catalog as graph_catalog
from experiments.nfchain.ordered_analytical import offered_cycle, verify_calibration
from experiments.nfchain.replay_trial import PIPELINE_PROTOCOL
from experiments.nfchain.staged_replay import replay_roles


ROOT = Path(__file__).resolve().parents[2]
PAPER = "https://www.usenix.org/system/files/nsdi25-lin-jiaxin.pdf"
KEYED_MODEL = "nfchain-pipeline-keyed-primitive-service-v1"
TABLE_INDEX = {name: index for index, (name, _, _) in enumerate(TABLE_SCHEMAS)}
ELIDED = ordered.REMATERIALIZE | {"ep2.return", "ep2.terminate"}
RUNTIME_SOURCES = (*SOURCE_NAMES, *pipeline_runtime.BUILD_SOURCES, "compiler/nfchain/pipeline_binding.py")
ANALYSIS_SOURCES = ("compiler/dpdk/contract.py", "compiler/resource_profile.py", "compiler/nfchain/contract.py",
                    "compiler/nfchain/ordered.py", "compiler/nfchain/pipeline.py",
                    "experiments/nfchain/ordered_analytical.py", "experiments/nfchain/staged_replay.py")
KEYED_ANALYSIS_SOURCES = ("compiler/nfchain/pipeline_keys.py", "experiments/nfchain/inputs.py",
                          "experiments/nfchain/replay_input.py")
SCAN_METRICS = {name: name.removeprefix("@nfchain_") for name in pipeline.PAYLOAD_CALLS}


def _active(operation):
    return (operation["name"] not in ELIDED and not operation.get("is_terminator")
            and not pipeline.event_creation(operation) and not operation["event_dispatch"])


def _operation_ns(operation, costs):
    if not _active(operation):
        return 0
    if access := operation.get("table_access"):
        metric = f"{access['kind']}_t{TABLE_INDEX[access['table']]}"
        return costs[metric]
    if record := operation.get("packet_buffer"):
        return record["record_width_bits"] / 8 * costs["copy_byte"]
    if operation["name"] == "ep2.call":
        return costs[SCAN_METRICS[operation["attributes"]["callee"]]]
    return costs["integer_instruction"]


def _rank(result):
    return (result["estimated_service_ns"], max(result["busiest_workers_ns"]),
            sum(result["handoff_bytes"]), sum(result["replicas"]), result["candidate_id"])


class _Model:
    def __init__(self, catalog, descriptor, costs, timed_frames, frames, graph_shapes=None):
        if type(timed_frames) is not int or timed_frames < 1:
            raise ValueError("expected a positive timed frame count")
        if catalog["policy"] != pipeline.KEYED_POLICY:
            raise ValueError("expected the generated NFChain pipeline catalog")
        if (any(type(value) not in (int, float) or not isfinite(value) or value < 0 for value in costs.values())
                or costs["ring_round_trip"] <= 0):
            raise ValueError("expected finite nonnegative primitive costs and a positive ring cost")
        if not frames or timed_frames % len(frames) or costs.get("route_decode", 0) <= 0:
            raise ValueError("keyed comparison requires a verified complete cycle and positive route decode calibration")
        self.profile = profiles.validate_observed(catalog["resource_profile"], catalog["resource_profile"]["name"])
        self.operations = ordered.unplaced_stage(descriptor)["operations"]
        scanner_metrics = {SCAN_METRICS[op["attributes"]["callee"]] for op in self.operations if op["name"] == "ep2.call"}
        self.scanner_costs = {name: costs[name] for name in SCAN_METRICS.values() if costs.get(name, 0) > 0}
        if scanner_metrics != self.scanner_costs.keys():
            raise ValueError("payload signature operation requires matching positive calibration")
        self.operation_ns = [_operation_ns(operation, costs) for operation in self.operations]
        self.graph_operations_ns = {
            shape: ([sum(_operation_ns(op, costs) for op in stage) for stage in operations], sizes)
            for shape, (operations, sizes) in (graph_shapes or {}).items()}
        self.handoff_bytes = {int(cut): sum(ordered.record_bytes(field["type"]) for field in fields)
                              for cut, fields in catalog["handoffs"].items()}
        self.visit_ns = costs["ring_round_trip"] / 2
        self.copy_ns = costs["copy_byte"]
        self.admission_ns = costs["admission"]
        self.poll_ns = costs["empty_ring_poll"]
        self.frames = timed_frames
        self.cycle = frames
        self.decode_ns = costs["route_decode"]
        self.keyed_calls = {}

    def _worker_calls(self, replicas, keys):
        if not keys:
            return mixed_radix_worker_calls(self.frames, replicas)
        binding = tuple(replicas), tuple(keys)
        if binding not in self.keyed_calls:
            self.keyed_calls[binding] = pipeline_runtime.pipeline_worker_calls(
                self.cycle, replicas, keys, repeats=self.frames // len(self.cycle))
        return self.keyed_calls[binding]

    def estimate(self, row):
        replicas = row["replicas"]
        if "graph" in row:
            placement = dict(graph=row["graph"])
            operation_ns, handoff_bytes = self.graph_operations_ns[row["graph"]]
        else:
            cuts = row["cuts"]
            placement = dict(cuts=cuts)
            bounds = (0, *cuts, len(self.operations))
            operation_ns = [sum(self.operation_ns[lo:hi]) for lo, hi in zip(bounds, bounds[1:])]
            handoff_bytes = [self.handoff_bytes[cut] for cut in cuts]
        # the sending worker copies typed values to a packet-owned slot
        # the buffer stays in place and the controller routes a slot through the rings
        handoff_ns = [size * self.copy_ns for size in handoff_bytes] + [0]
        service = [work + transfer + self.visit_ns for work, transfer in zip(operation_ns, handoff_ns, strict=True)]
        keys = row["stage_keys"] if any(row.get("stage_keys", ())) else None
        calls = iter(self._worker_calls(replicas, keys))
        stage_calls = [[next(calls) for _ in range(count)] for count in replicas]
        workers = [demand * max(counts) / self.frames for demand, counts in zip(service, stage_calls, strict=True)]
        route_ns = self.decode_ns if keys else 0
        controller = self.admission_ns + route_ns + len(replicas) * self.visit_ns + sum(replicas) * self.poll_ns
        credits = (controller + sum(service)) / self.profile["contexts"]
        return dict(candidate_id=row["id"], **placement, replicas=replicas, controller_ns=controller,
                    stage_operation_ns=operation_ns, handoff_bytes=handoff_bytes, stage_handoff_ns=handoff_ns,
                    stage_service_ns=service, stage_worker_calls=stage_calls, busiest_workers_ns=workers,
                    credit_bound_ns=credits, estimated_service_ns=max(controller, credits, *workers),
                    stage_keys=keys, controller_route_decode_ns=route_ns)

    def report(self, catalog, scores, **fields):
        selected = min(scores, key=_rank)
        route = dict(worker_routing="keyed-or-mixed-radix-v1", mapping_scope="generated keyed and ordered worker allocations",
                     controller_route_decode_ns=self.decode_ns)
        model = KEYED_MODEL
        if self.graph_operations_ns:
            model += "/graph-v1"
            route["mapping_scope"] = "generated contiguous and compiler graph worker allocations"
        if "payload_signature" in self.scanner_costs:
            model += "/payload-signature-v1"
            fields["payload_signature_ns_per_frame"] = self.scanner_costs["payload_signature"]
        return dict(model=model, paper=PAPER, selected_id=selected["candidate_id"],
                    reference_id=catalog["reference_id"], catalog_size=len(catalog["candidates"]),
                    distinct_mappings_scored=len(scores), timed_frames=self.frames,
                    resource_profile=self.profile, credit_limit=self.profile["contexts"],
                    worker_ring_visit_ns=self.visit_ns, controller_admission_ns=self.admission_ns,
                    controller_empty_poll_per_worker_ns=self.poll_ns, handoff_copy_ns_per_byte=self.copy_ns,
                    target_layout_labels_used=False, **route, **fields)


def rank_catalog(catalog, descriptor, costs, timed_frames, *, frames, graph_shapes=None):
    """Rank each legal catalog row using the dry service estimate."""
    model = _Model(catalog, descriptor, costs, timed_frames, frames, graph_shapes)
    ranked = sorted((model.estimate(row) for row in catalog["candidates"]), key=_rank)
    return model.report(catalog, ranked, kind="nfchain-pipeline-analytical-catalog-v1", ranking=ranked)


def select(plan, workload, calibration, timed_frames, *, descriptor_tool, splitter,
           graph_plan=None, graph_plan_sha256=None):
    """Score the fixed4 v7 catalog using a retained primitive calibration."""
    catalog_path = plan / "catalog.json"
    catalog_bytes = catalog_path.read_bytes()
    frozen = json.loads(catalog_bytes)
    if frozen["policy"] != pipeline.KEYED_POLICY or (graph_plan is None) != (graph_plan_sha256 is None):
        raise ValueError("graph ranking requires a pinned nomination and keyed compiler plan")
    calibrated = verify_calibration(calibration, workload)
    cohort = calibrated["input"]
    cycle = cohort["cycle_frames"]
    replay_roles(dict(capture=cycle, **{f"timed-{index}": timed_frames for index in range(1, 4)}))
    if timed_frames % cycle:
        raise ValueError("pipeline comparison requires complete timed replay cycles beyond the captured witness")

    baseline = plan / "baseline.mlir"
    program = cohort["program_contract"]
    source = digest(baseline)
    table_profile, source_program = pipeline_binding.source_contract(source)
    if source_program != program or cohort["table_profile"] != table_profile:
        raise ValueError("calibration and compiler source use different program contracts")
    description_path = plan / "describe.stdout"
    preparation_path = plan / "preparation.json"
    preparation_sha = digest(preparation_path)
    preparation = json.loads(preparation_path.read_bytes())
    prepare_ns = preparation["prepare_ns"]
    if type(prepare_ns) is not int or prepare_ns < 0:
        raise ValueError("invalid compiler preparation time")
    tools = {"descriptor": executable(descriptor_tool), "splitter": executable(splitter)}
    tool_pins = {name: digest(path) for name, path in tools.items()}
    pins = {baseline: source, description_path: preparation["descriptor_sha256"],
            catalog_path: preparation["catalog_sha256"], preparation_path: preparation_sha}
    if (sha256(catalog_bytes).hexdigest() != pins[catalog_path]
            or any(digest(path) != sha for path, sha in pins.items())
            or tool_pins != {"descriptor": preparation["tool_sha256"], "splitter": preparation["splitter_sha256"]}):
        raise ValueError("comparison source, catalog or tools differ from the prepared pipeline")
    runtime_sources = RUNTIME_SOURCES + PAYLOAD_SIGNATURE_SOURCES
    runtime = {name: digest(ROOT / name) for name in runtime_sources}
    analysis = {name: digest(ROOT / name) for name in ANALYSIS_SOURCES + KEYED_ANALYSIS_SOURCES}

    started = time.monotonic_ns()
    with TemporaryDirectory() as temporary:
        temporary = Path(temporary)
        command(temporary, "unplaced", [tools["splitter"], str(baseline), "--check-input"])
        descriptor = json.loads(command(temporary, "describe", [tools["descriptor"], str(baseline)]).stdout)
        if digest(temporary / "describe.stdout") != pins[description_path]:
            raise ValueError("comparison descriptor differs from the admitted source and tool")
    catalog = pipeline.catalog(descriptor, source)
    if ordered.encoded(catalog) != ordered.encoded(frozen):
        raise ValueError("v7 comparison requires the frozen fixed4 compiler-derived catalog")
    graph_shapes, graph_fields = None, {}
    if graph_plan is not None:
        catalog, _, graph_shapes = graph_catalog.combine(catalog, graph_plan, graph_plan_sha256, pins[description_path])
        graph_fields = dict(graph_plan_sha256=graph_plan_sha256)
        pins[graph_plan / "nominations.json"] = graph_plan_sha256
        for name in ("compiler/nfchain/graph/catalog.py", "compiler/nfchain/graph/prepare.py",
                     "compiler/nfchain/pipeline_moves.py", "compiler/schedules/moves.py"):
            analysis[name] = digest(ROOT / name)
    frames = offered_cycle(workload)
    if (len(frames) != cycle or digest(workload / "manifest.json") != cohort["manifest_sha256"]
                  or digest(workload / "offered.pcap") != cohort["pcap_sha256"]):
        raise ValueError("keyed route cycle differs from the calibrated input")
    analysis_check_ns = time.monotonic_ns() - started

    started = time.monotonic_ns()
    costs = calibrated["ns_per_unit"]
    result = rank_catalog(catalog, descriptor, costs, timed_frames, frames=frames, graph_shapes=graph_shapes)
    optimizer_wall_ns = time.monotonic_ns() - started
    if (any(digest(path) != sha for path, sha in pins.items())
            or any(digest(path) != tool_pins[name] for name, path in tools.items())
            or any(digest(ROOT / name) != sha for name, sha in (runtime | analysis).items())):
        raise ValueError("comparison source, catalog, tools or runtime changed during analysis")
    return dict(result, source_sha256=source, catalog_sha256=pins[catalog_path],
                descriptor_sha256=pins[description_path], preparation_sha256=preparation_sha,
                analysis_tools_sha256=tool_pins,
                scorer_sha256=digest(__file__), runtime_sources_sha256=runtime, analysis_sources_sha256=analysis,
                protocol_id=PIPELINE_PROTOCOL,
                table_profile=table_profile, pcap_preload=cycle,
                preparation_ns=prepare_ns, analysis_check_ns=analysis_check_ns,
                optimizer_wall_ns=optimizer_wall_ns, calibration=calibrated, **graph_fields)
