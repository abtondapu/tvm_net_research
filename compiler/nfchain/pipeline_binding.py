"""Bind a selected NFChain compiler witness to the ordered packet runtime."""

from hashlib import sha256
import json
from pathlib import Path

from compiler import resource_profile as profiles
from compiler.command_evidence import digest
from compiler.nfchain import ordered, pipeline, pipeline_keys
from compiler.nfchain.app_contract import TABLE_CAPACITIES
from compiler.nfchain.contract import OUTPUT_CURSOR, TABLE_SCHEMAS
from compiler.nfchain.ordered import source_contract


HEADERS = ("pipeline_layout.h", "pipeline_handoff.h")


def _checked_file(directory, name, pins):
    path = directory / name
    if digest(path) != pins.get(name):
        raise ValueError(f"digest mismatch for selected pipeline artifact {name}")
    return path


def stage_metadata(intervals, stages):
    table_indices = {name: index for index, (name, _, _) in enumerate(TABLE_SCHEMAS)}
    cursor_bits = 0
    metadata = []
    for operations, stage in zip(intervals, stages, strict=True):
        effects = []
        for operation in operations:
            if packet := operation.get("packet_buffer"):
                width = packet["record_width_bits"]
                if packet["offset_bits"] != cursor_bits or width <= 0 or width % 8:
                    raise ValueError("pipeline packet cursor does not follow the admitted byte layout")
                cursor_bits += width
            if access := operation.get("table_access"):
                if access["table"] not in table_indices or access["kind"] not in ("lookup", "update"):
                    raise ValueError("pipeline uses a table effect outside the runtime ABI")
                effects.append(dict(table=table_indices[access["table"]], kind=access["kind"]))
        metadata.append(dict(symbol=stage["symbol"], workers=stage["workers"],
                             end_cursor=cursor_bits // 8, effects=effects))
    if cursor_bits != OUTPUT_CURSOR * 8:
        raise ValueError("pipeline terminal cursor differs from the admitted packet layout")
    return metadata


def _layout_header(replicas, capacity, selector, members, keys):
    padded = replicas + [0] * (3 - len(replicas))
    replica_values = ", ".join(map(str, padded))
    return "\n".join([
        "#ifndef NFCHAIN_PIPELINE_LAYOUT_H", "#define NFCHAIN_PIPELINE_LAYOUT_H", "#include <stdint.h>", "",
        f"#define NFCHAIN_PIPELINE_STAGES {len(replicas)}", "",
        "enum {",
        f"    NFCHAIN_PIPELINE_FIRST = {replicas[0]},",
        f"    NFCHAIN_PIPELINE_WORKERS = {sum(replicas)},",
        f"    NFCHAIN_PIPELINE_TABLE_CAPACITY = {capacity},",
        f"    NFCHAIN_PIPELINE_RESOURCE_SELECTOR = {selector}",
        "};",
        f"#define NFCHAIN_PIPELINE_REPLICAS {{{replica_values}}}",
        *(["#define NFCHAIN_PIPELINE_KEYS {" + ", ".join(map(str, keys)) + "}"] if keys else []), "",
        "struct nfchain_pipeline_events {",
        *(members or ["    uint8_t unused;"]),
        "};", "#endif", "",
    ])


def worker_headers(replicas, capacity, selector, handoffs, stages, stage_keys=None):
    members, wrappers, calls, effects, ends = [], [], [], [], []
    for stage in stages:
        for effect in stage["effects"]:
            offset = " + NFCHAIN_TABLES" if effect["kind"] == "update" else ""
            effects.append(f"{effect['table']}{offset}")
        ends.append(str(len(effects)))
    ingress = stages[0]["symbol"]
    calls.append(f"    case 0: {ingress}(&packet->buffer); return;")
    for edge, handoff in enumerate(handoffs):
        name = stages[edge + 1]["symbol"]
        declarations, parameters, copies, arguments = [], [], [], []
        for index, field in enumerate(handoff["arguments"]):
            info = field["type"]
            arg = f"a{index}"
            member = f"edge{edge}_value{index}"
            slot = f"event->{member}"
            if info["kind"] == "buffer":
                buffer = arg
                ctype = "void *"
                arguments.append("&packet->buffer")
            else:
                if info["kind"] == "struct":
                    ctype = "void *"
                    members.append(f"    _Alignas(8) uint8_t {member}[{ordered.record_bytes(info)}];")
                    copies.extend([f'    require({arg} != NULL, "missing pipeline record argument");',
                                   f"    memcpy({slot}, {arg}, sizeof {slot});"])
                else:
                    ctype = f"uint{info['bits']}_t"
                    members.append(f"    {ctype} {member};")
                    copies.append(f"    {slot} = {arg};")
                arguments.append(f"packet->event.{member}")
            declarations.append(ctype)
            parameters.append(f"{ctype} {arg}")
        capture = f"pipeline_capture({edge}, {buffer}, {stages[edge]['end_cursor']})"
        wrappers.extend([f"extern void {name}({', '.join(declarations)});",
                         f"void __wrapper__{name}({', '.join(parameters)}) {{",
                         (f"    struct nfchain_pipeline_events *event = {capture};" if copies
                          else f"    (void){capture};"),
                         *copies, "}", ""])
        calls.extend([f"    case {edge + 1}:",
                      f"        {name}({', '.join(arguments)});",
                      "        return;"])
    handoff_header = "\n".join([
        f"extern void {ingress}(struct nfchain_buffer *);",
        f"static const unsigned pipeline_effect_end[NFCHAIN_PIPELINE_STAGES] = {{{', '.join(ends)}}};",
        f"static const unsigned pipeline_effects[] = {{{', '.join(effects)}}};", "",
        *wrappers,
        "static void pipeline_run_stage(struct nfchain_packet *packet, unsigned stage) {",
        "    switch (stage) {", *calls, "    }",
        '    require(0, "unknown generated pipeline stage");', "}", "",
    ])
    keys = [*(pipeline_keys.IDS[key] for key in stage_keys), *([0] * (3 - len(stage_keys)))] if stage_keys else []
    layout_header = _layout_header(replicas, capacity, selector, members, keys)
    return dict(zip(HEADERS, (layout_header, handoff_header), strict=True))


def admission_probe_headers(table_profile):
    """Use the pipeline ABI for admission without executing generated stages."""
    stage = dict(symbol="__nfchain_unused_probe_handler", effects=[])
    return worker_headers([1], TABLE_CAPACITIES[table_profile], profiles.get().selector, [], [stage])


def verify_worker_abi(generated, handoffs, stages, *, graph_symbols=False):
    symbols = [stage["symbol"] for stage in stages] if graph_symbols else None
    pipeline.checked_abi(generated, handoffs, symbols=symbols)
    pipeline.verify_payload_calls(generated, stages)
    terminal = "declare void @__wrapper____handler_NET_SEND_net_send(ptr)"
    expected = [terminal, *(f"declare void @__wrapper__{stage['symbol']}({edge['llvm_abi']})"
                            for stage, edge in zip(stages[1:], handoffs, strict=True))]
    wrappers = [line for line in generated.read_text().splitlines()
                if line.startswith("declare ") and "@__wrapper____handler_" in line]
    if sorted(wrappers) != sorted(expected):
        raise ValueError("generated LLVM dispatch declarations differ from the runtime pipeline ABI")


def _derive(plan, selected, selected_sha256):
    raw = (selected / "verification.json").read_bytes()
    if sha256(raw).hexdigest() != selected_sha256:
        raise ValueError("selected pipeline receipt differs from its pinned digest")
    witness = json.loads(raw)
    if witness["kind"] != "nfchain-pipeline-compiler-witness-v1":
        raise ValueError("expected a selected pipeline compiler witness")
    pins = witness["files_sha256"]
    preparation = json.loads((plan / "preparation.json").read_bytes())
    catalog_bytes = (plan / "catalog.json").read_bytes()
    catalog_sha256 = sha256(catalog_bytes).hexdigest()
    if (catalog_sha256 != witness["catalog_sha256"] or catalog_sha256 != preparation["catalog_sha256"]
            or witness["tools_sha256"]["descriptor"] != preparation["tool_sha256"]
            or witness["tools_sha256"]["splitter"] != preparation["splitter_sha256"]):
        raise ValueError("selected pipeline witness differs from the prepared catalog or analysis tools")

    source_sha256 = digest(plan / "baseline.mlir")
    table_profile, program = source_contract(source_sha256)
    baseline = _checked_file(selected, "baseline.mlir", pins)
    prepared_description = (plan / "describe.stdout").read_bytes()
    selected_description = _checked_file(selected, "describe.stdout", pins).read_bytes()
    if (pins[baseline.name] != source_sha256 or prepared_description != selected_description
            or sha256(prepared_description).hexdigest() != preparation["descriptor_sha256"]):
        raise ValueError("selected pipeline source or typed descriptor differs from the preparation")
    original = json.loads(prepared_description)
    capacity = TABLE_CAPACITIES[table_profile]
    globals_schema = [(item["name"], item["type"]["key_type"]["bits"],
                       tuple(field["bits"] for field in item["type"]["value_type"]["fields"]))
                      for item in original["globals"]]
    if (tuple(globals_schema) != TABLE_SCHEMAS
            or any(item["type"]["capacity"] != capacity for item in original["globals"])):
        raise ValueError("pipeline table schema or capacity differs from the runtime ABI")

    frozen = json.loads(catalog_bytes)
    resource = profiles.get(frozen["resource_profile"]["name"])
    admitted = pipeline.catalog(original, source_sha256)
    if ordered.encoded(admitted) != ordered.encoded(frozen):
        raise ValueError("pipeline catalog does not reproduce from its prepared typed source")
    row = next((row for row in admitted["candidates"] if row["id"] == witness["candidate"]["id"]), None)
    if row is None or ordered.encoded(row) != ordered.encoded(witness["candidate"]):
        raise ValueError("selected pipeline candidate differs from the source-derived layout")

    cuts, replicas = row["cuts"], row["replicas"]
    boundaries = [admitted["handoffs"][str(cut)] for cut in cuts]
    handoffs = [dict(llvm_abi=", ".join(f"i{field['type']['bits']}" if field["type"]["kind"] == "integer"
                                       else "ptr" for field in edge), arguments=edge) for edge in boundaries]
    if ordered.encoded(handoffs) != ordered.encoded(witness["handoffs"]):
        raise ValueError("selected pipeline handoff differs from the source-derived values and types")

    ingress = ordered.unplaced_stage(original)
    operations = ingress["operations"]
    bounds = (0, *cuts, len(operations))
    intervals = [operations[lo:hi] for lo, hi in zip(bounds, bounds[1:])]
    stages = [ingress]
    if cuts:
        operand_report = _checked_file(selected, "split.stderr", pins)
        values = [[field["value"] for field in edge] for edge in boundaries]
        if ordered.encoded(json.loads(operand_report.read_bytes())) != ordered.encoded(
                values[0] if len(cuts) == 1 else values):
            raise ValueError("selected split reports different pipeline handoff operands")
        mapped = _checked_file(selected, "mapped.mlir", pins)
        realized = json.loads(_checked_file(selected, "mapped-describe.stdout", pins).read_bytes())
        stages = realized["ordered_stages"]
        ordered.validate_mapping(mapped, stages, replicas)
        expected_effects = [ordered.stage_effects(ops) + ([("dispatch",)] if index < len(cuts) else [])
                            for index, ops in enumerate(intervals)]
        arguments = [ingress["arguments"], *[[field["type"] for field in edge] for edge in boundaries]]
        if (realized["globals"] != original["globals"]
                or ordered.encoded([stage["arguments"] for stage in stages]) != ordered.encoded(arguments)
                or [ordered.stage_effects(stage["operations"]) for stage in stages] != expected_effects):
            raise ValueError("mapped pipeline arguments or effects differ from their source intervals")
    if ordered.encoded(stages) != ordered.encoded(witness["stages"]):
        raise ValueError("selected pipeline stage receipt differs from the realized typed stages")
    pipeline_keys.verify(row, operations, stages, boundaries)
    if row.get("stage_keys") and pipeline_keys.partitioned_stage_keys(stages, replicas) != row["stage_keys"]:
        raise ValueError("realized event handoff differs from the selected table owners")

    generated = _checked_file(selected, "generated.ll", pins)
    verify_worker_abi(generated, handoffs, stages)

    stages_metadata = stage_metadata(intervals, stages)
    headers = worker_headers(replicas, capacity, resource.selector, handoffs, stages_metadata, row.get("stage_keys"))
    binding = dict(candidate=row, table_profile=table_profile, resource_profile=resource.name,
                   selected_sha256=selected_sha256, catalog_sha256=catalog_sha256, source_sha256=source_sha256,
                   handoffs=handoffs, stages=stages_metadata, files_sha256={generated.name: pins[generated.name]})
    if program:
        binding["program_contract"] = program
    return binding, headers


def bind(plan, selected, selected_sha256, directory):
    """Verify the plan and pinned build before creating the two runtime headers."""
    try:
        result, headers = _derive(Path(plan), Path(selected), selected_sha256)
    except (IndexError, KeyError, TypeError) as error:
        raise ValueError("malformed selected pipeline witness or prepared catalog") from error
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    try:
        for name, header in headers.items():
            path = directory / name
            with path.open("xb") as output:
                written.append(path)
                data = header.encode()
                output.write(data)
            result["files_sha256"][name] = sha256(data).hexdigest()
    except OSError:
        for path in written:
            path.unlink()
        raise
    return result
