"""Verify an Alkali-selected NFChain graph and enumerate its legal allocations."""

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import shutil

from compiler.command_evidence import executable, command, digest, write_json
from compiler.nfchain import ordered, pipeline_binding, pipeline_keys
from compiler.resource_profile import DEFAULT, record


KIND = "nfchain-graph-nomination-v2"
INGRESS = "__handler_NET_RECV_process_packet"
TERMINAL = "__handler_NET_SEND_net_send"


def allocations(stages, limits):
    """Check ownership using the actual event operands of the graph."""
    count = len(stages)
    pipeline_keys.partitioned_stage_keys(stages, [1] * count)
    for replicas in product(range(1, limits["workers"] - count + 2), repeat=count):
        if sum(replicas) > limits["workers"]:
            continue
        try:
            keys = pipeline_keys.partitioned_stage_keys(stages, replicas)
        except ValueError as error:
            if str(error) != "replicated mutable stage needs one verified packet key":
                raise
            continue
        yield list(replicas), keys


def typed_stages(description, original, count):
    stages = description["ordered_stages"]
    if (len(stages) != count or description["globals"] != original["globals"]
            or stages[0]["symbol"] != INGRESS or stages[-1]["successors"] != [TERMINAL]
            or [stage["workers"] for stage in stages] != [[f"cu{i}"] for i in range(1, count + 1)]):
        raise ValueError("graph mapping differs from the source tables or requested stage chain")
    operations = [stage["operations"] for stage in stages]
    pipeline_binding.stage_metadata(operations, stages)
    expected = _graph_effects(ordered.unplaced_stage(original)["operations"])
    actual = _graph_effects(op for group in operations for op in group)
    if actual != expected:
        raise ValueError("graph stages changed source packet effects, table operations or update order")
    return stages


def candidate_row(source, profile, shape, replicas, keys):
    identity = dict(kind=KIND, source=source, graph=shape,
                    resource_profile=profile, replicas=replicas, stage_keys=keys)
    return dict(id="nfchain-graph-" + sha256(ordered.encoded(identity)).hexdigest(),
                graph=shape, replicas=replicas, stage_keys=keys)


def _graph_effects(operations):
    tables, updates, cursor, reads = defaultdict(list), [], [], Counter()
    for op in operations:
        if access := op.get("table_access"):
            table, operation = access["table"], access["kind"]
            tables[table].append(operation)
            if operation == "update":
                updates.append(table)
        elif op.get("packet_buffer"):
            cursor.append(ordered.effect(op))
        elif op.get("packet_read"):
            reads[ordered.effect(op), op.get("attributes", {}).get("callee")] += 1
    return tables, updates, cursor, reads


def map_graph(run, compiler, cut, replicas=None):
    mapped = run / "mapped.mlir"
    remap = "--ep2-pipeline-canon=mode=netronome"
    if replicas is not None:
        remap += " rep=" + ",".join(map(str, replicas))
    command(run, "map", [compiler, str(cut), remap,
                         "-canonicalize", "-cse", "-canonicalize", "-o", str(mapped)])
    return mapped


def graph_atoms(count):
    return ["process_packet", *(f"process_packet_{i}" for i in range(1, count))]


def graph_handoffs(stages):
    """Read the typed event operands after the direct-chain ownership check."""
    handoffs = []
    for producer, consumer in zip(stages[:-1], stages[1:], strict=True):
        operations = producer["operations"]
        dispatch, = [op for op in operations if op["event_dispatch"]]
        ref, = dispatch["operands"]
        operands = operations[ref["op"]]["operands"]
        arguments = consumer["arguments"]
        if len(operands) == len(arguments) + 1:
            operands = operands[1:]  # ownership already checked the event's optional atom
        live = list(zip(map(ordered.key, operands), arguments, strict=True))
        if (sum(info["kind"] == "buffer" for _, info in live) != 1
                or not ordered.supported_live_values(operations, live)):
            raise ValueError("graph handoff needs one packet buffer and independent supported live values")
        handoffs.append(dict(arguments=[dict(type=arg) for arg in arguments],
                             llvm_abi=", ".join(f"i{arg['bits']}" if arg["kind"] == "integer" else "ptr"
                                                for arg in arguments)))
    return handoffs



def prepare(baseline, mapped, unassigned, workers, directory, *, compiler, buffer_checker, descriptor_tool):
    """Add the selected cut's legal allocations to the candidate catalog."""
    limits = record(DEFAULT)
    count = len(workers)
    if not 2 <= count <= limits["stages"]:
        raise ValueError("the Alkali mapping exceeds the staged NFChain backend")
    tools = {name: executable(path) for name, path in
             dict(compiler=compiler, buffers=buffer_checker, descriptor=descriptor_tool).items()}
    directory = Path(directory).resolve()
    directory.mkdir(parents=True)
    cut = directory / "cut.mlir"
    shutil.copyfile(unassigned, cut)
    shutil.copyfile(baseline, directory / "baseline.mlir")
    source = digest(baseline)
    table_profile, program = ordered.source_contract(source)
    original = ordered.describe(directory, "describe", tools["descriptor"], directory / "baseline.mlir")
    command(directory, "buffers", [tools["buffers"], str(cut)])

    selected_dir = directory / "selected"
    selected_dir.mkdir()
    selected = map_graph(selected_dir, tools["compiler"], mapped)
    description = ordered.describe(selected_dir, "mapped-describe", tools["descriptor"], selected)
    replicas = list(map(len, workers))
    selected_stages = description["ordered_stages"]
    if [stage["workers"] for stage in selected_stages] != workers:
        raise ValueError("graph normalization changed the chosen worker roles")
    ordered.validate_mapping(selected, selected_stages, replicas, atoms=graph_atoms(count))

    base = map_graph(directory, tools["compiler"], cut, [1] * count)
    from_descriptor = ordered.describe(directory, "mapped-describe", tools["descriptor"], base)
    stages = typed_stages(from_descriptor, original, count)
    normalized = [{**stage, "workers": [f"cu{index}"]} for index, stage in enumerate(selected_stages, 1)]
    if normalized != stages:
        raise ValueError("replica mapping changed the selected graph")
    ordered.validate_mapping(base, stages, [1] * count, atoms=graph_atoms(count))
    graph_handoffs(stages)
    shape = sha256(ordered.encoded(stages)).hexdigest()
    candidates = [candidate_row(source, DEFAULT, shape, sizes, keys) for sizes, keys in allocations(stages, limits)]
    chosen = [row for row in candidates if row["replicas"] == replicas]
    if len(chosen) != 1:
        raise ValueError("the selected worker allocation fails NFChain ownership checks")
    write_json(directory / "nominations.json", dict(kind=KIND, source_sha256=source,
        table_profile=table_profile, program_contract=program, resource_profile=limits,
        tools_sha256={name: digest(path) for name, path in tools.items()},
        source_descriptor_sha256=digest(directory / "describe.stdout"), graph=shape,
        cut_sha256=digest(cut), mapped_sha256=digest(base),
        descriptor_sha256=digest(directory / "mapped-describe.stdout"), candidates=candidates))
    return chosen[0]["id"]
