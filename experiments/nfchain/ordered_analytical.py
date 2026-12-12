"""Independent calibration and source-only comparison for ordered NFChain."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from compiler.command_evidence import digest
from compiler.dpdk.contract import VERSION, target
from compiler.nfchain.pipeline_binding import admission_probe_headers
from compiler.nfchain.app_contract import PAYLOAD_SIGNATURE_SOURCES, WIDE_TABLE_PROFILE
from compiler.nfchain.contract import HEADER_BYTES, MASK32, packet_fields
from compiler.nfchain.payload_contract import (
    PAYLOAD_SIGNATURE_CONTRACT, PAYLOAD_SIGNATURE_OFFSET, payload_signature,
)
from experiments.nfchain import replay_input


ROOT = Path(__file__).resolve().parents[2]
PROBE_SOURCE = "compiler/nfchain/analytical_probe.c"
PROBE_SOURCES = (
    PROBE_SOURCE, "compiler/nfchain/runtime.c", "compiler/nfchain/runtime.h",
    "compiler/nfchain/tables.c", "compiler/nfchain/tables.h", "compiler/runtime_profile.h", "compiler/dpdk_runtime.h",
)
ADMISSION_IN_PLACE = "in-place"
TABLE_METRICS = {"admission_in_place", *(f"lookup_t{index}" for index in (0, 1, 2, 4, 6, 7)),
                 *(f"update_t{index}" for index in (4, 6, 7))}


def offered_cycle(workload):
    _, cycle, _ = replay_input.load(workload)
    return tuple(cycle)


def explicit_rows(cycle):
    header = cycle[0][:HEADER_BYTES]
    for frame in cycle:
        # the probe patches length, addresses and source port before admission
        if (frame[:16], frame[18:26], frame[34:38], frame[40:HEADER_BYTES]) != (
                header[:16], header[18:26], header[34:38], header[40:]):
            raise ValueError("explicit capture headers differ outside the probe projection")
        _, ip, tcp = packet_fields(frame)
        source, destination = ip[6:8]
        sport, dport = tcp[:2]
        yield dict(fid=(source + destination + sport + dport) & MASK32, source_ip=source,
                   destination_ip=destination, source_port=sport, frame_size=len(frame))


def _signature_inputs(cycle):
    offset = PAYLOAD_SIGNATURE_OFFSET
    payloads = {frame[offset:]: None for frame in cycle}
    for index, payload in enumerate(payloads):
        payloads[payload] = index
        yield f'static const uint8_t payload_{index}[] ='
        for start in range(0, max(len(payload), 1), 64):
            escaped = "".join(f"\\x{byte:02x}" for byte in payload[start:start + 64])
            yield f'    "{escaped}"'
        yield ";"
    yield "static const struct { const uint8_t *data; uint8_t mask; } probe_payloads[PROBE_PACKETS] = {"
    for frame in cycle:
        yield f"    {{ payload_{payloads[frame[offset:]]}, {payload_signature(frame)} }},"
    yield "};"


def projection(workload):
    """Project a verified replay cycle into the primitive probe's static input."""
    manifest, cycle, tables = replay_input.load(workload)
    count, header = len(cycle), cycle[0][:HEADER_BYTES]
    profile = manifest["table_profile"]
    program = manifest.get("program_contract")
    if program != PAYLOAD_SIGNATURE_CONTRACT or profile != WIDE_TABLE_PROFILE:
        raise ValueError("calibration requires the wide payload-signature workload")
    rows = explicit_rows(cycle)
    lines = [
        f"enum {{ PROBE_PACKETS = {count} }};",
        "struct probe_packet { uint32_t fid, source, destination; uint16_t port, size; };",
    ]
    lines.append(f"static const uint8_t probe_header[] = {{ {', '.join(map(str, header))} }};")
    lines.append("static const struct probe_packet probe_packets[PROBE_PACKETS] = {")
    for packet in rows:
        lines.append("    { " + ", ".join(str(packet[name]) + "u" for name in
                     ("fid", "source_ip", "destination_ip", "source_port", "frame_size")) + " },")
    lines.append("};")
    lines.extend(_signature_inputs(cycle))
    lines.append("static const struct nfchain_table probe_tables[NFCHAIN_TABLES] = {")
    for table in tables:
        entries = table["entries"]
        lines.append(f"    {{ .count = {len(entries)}, .entries = {{")
        for entry in entries:
            fields = ", ".join(f"UINT64_C({value})" for value in entry["value"])
            lines.append(f"        {{ {entry['key']}u, {{ {fields} }} }},")
        lines.append("    } },")
    lines.extend(["};", ""])
    source = "\n".join(lines).encode()
    evidence = dict(kind="nfchain-signature-calibration-input-v1", cycle_frames=count,
                    manifest_sha256=digest(workload / "manifest.json"),
                    pcap_sha256=manifest["files"]["offered.pcap"], tables_sha256=manifest["files"]["tables.bin"],
                    header_sha256=sha256(source).hexdigest(), table_profile=profile,
                    program_contract=program, keyed=True)
    return source, evidence


def calibration_input(workload, output):
    source, evidence = projection(workload)
    with output.open("xb") as header_file:
        header_file.write(source)
    return evidence


def primitive_costs(samples, cycle_frames):
    if type(cycle_frames) is not int or cycle_frames < 1:
        raise ValueError("expected a positive workload cycle size")
    # work counts are part of the compiled probe's versioned measurement protocol
    iterations = 131072
    packets = iterations // cycle_frames * cycle_frames or cycle_frames
    units = {**dict.fromkeys(TABLE_METRICS, packets), "integer_instruction": 4 * iterations,
             "copy_byte": 1280 * iterations, "ring_round_trip": 32768, "empty_ring_poll": iterations}
    units.update(route_decode=packets, payload_signature=packets)
    try:
        rows = iter(samples)
    except TypeError as error:
        raise ValueError("missing ordered calibration samples") from error
    values = defaultdict(list)
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"metric", "units", "elapsed_ns"}
                or not isinstance(row["metric"], str) or row["metric"] not in units
                or type(row["units"]) is not int or type(row["elapsed_ns"]) is not int
                or min(row["units"], row["elapsed_ns"]) <= 0):
            raise ValueError("invalid ordered calibration sample")
        name = row["metric"]
        if units[name] != row["units"]:
            raise ValueError("ordered calibration sample has the wrong work count")
        values[name].append(row["elapsed_ns"] / row["units"])
    incomplete = sorted(name for name in units if len(values[name]) != 5)
    if incomplete:
        raise ValueError("ordered calibration requires five samples per primitive: " + ", ".join(incomplete))
    values["admission"] = values.pop("admission_in_place")
    return {name: median(numbers) for name, numbers in sorted(values.items())}


def probe_sources_match(pins, sources):
    return all(pins.get(name) == digest(ROOT / name) for name in sources)


def _verified_timing(directory, scope, card, pins):
    path = directory / "timing.json"
    payload = path.read_bytes()
    timing = json.loads(payload)
    phases = dict(host_projection_ns=scope["host_projection_ns"], host_build_ns=scope["host_build_ns"],
                  target_process_ns=card["process_elapsed_ns"], primitive_ns=sum(row["elapsed_ns"] for row in card["samples"]))
    wall = ("transport_and_staging_ns", "postflight_ns")
    if (set(timing) != {*phases, *wall, *pins}
            or any(timing[name] != value for name, value in (phases | pins).items())
            or any(type(timing[name]) is not int or timing[name] <= 0 for name in (*phases, *wall))
            or not timing["primitive_ns"] <= timing["target_process_ns"] <= timing["transport_and_staging_ns"]):
        raise ValueError("calibration timing contradicts its scoped hardware evidence")
    platform = scope["platform"]
    if (set(platform) != {"hostname", "machine", "libc", "allowed_cpus"} or platform["machine"] != "aarch64"
            or any(not isinstance(platform[name], str) or not platform[name].strip() for name in ("hostname", "libc"))
            or not isinstance(platform["allowed_cpus"], list)
            or any(type(cpu) is not int or cpu < 0 for cpu in platform["allowed_cpus"])
            or len(set(platform["allowed_cpus"])) != len(platform["allowed_cpus"])
            or not set(card["cpus"]) <= set(platform["allowed_cpus"])):
        raise ValueError("calibration timing requires an explicit admitted target allocation")
    plat_bytes = json.dumps(platform, sort_keys=True, separators=(",", ":")).encode()
    elapsed = {name: timing[name] for name in (*phases, *wall)}
    elapsed["total_acquisition_ns"] = sum(timing[name] for name in ("host_projection_ns", "host_build_ns", *wall))
    return dict(timing=elapsed, timing_sha256=sha256(payload).hexdigest(), platform_sha256=sha256(plat_bytes).hexdigest())


def verify_calibration(directory, workload):
    scope_path, card_path = directory / "card-scope.json", directory / "card.json"
    scope, card = (json.loads(path.read_bytes()) for path in (scope_path, card_path))
    if scope["admission_mode"] != ADMISSION_IN_PLACE:
        raise ValueError("the comparison requires in-place admission calibration")
    source, expected = projection(workload)
    input_path = directory / "projection.json"
    probe = directory / "analytical-probe"
    target(probe)
    if (json.loads(input_path.read_bytes()) != expected
            or (directory / "analytical_input.h").read_bytes() != source):
        raise ValueError("calibration input differs from the verified replay cohort")
    cpus = card["cpus"]
    postflight = directory / "postflight.json"
    profile = expected["table_profile"]
    verify_pipeline_probe_inputs(directory, scope, profile)
    sources = (*PROBE_SOURCES, *PAYLOAD_SIGNATURE_SOURCES)
    if (scope["projection_sha256"] != digest(input_path)
            or scope["binary_sha256"] != card["binary_sha256"] or card["binary_sha256"] != digest(probe)
            or scope["cpus"] != cpus or len(cpus) != 2 or len(set(cpus)) != 2
            or any(type(cpu) is not int or cpu < 0 for cpu in cpus)
            or scope["sdk"]["Architecture"] != "arm64" or scope["dpdk_version"] != VERSION
            or scope["table_profile"] != profile
            or scope["measurement"] != "independent BF3 native software primitives"
            or not probe_sources_match(scope["source_sha256"], sources)
            or type(card["returncode"]) is not int or card["returncode"] != 0 or card["removed"] is not True
            or json.loads(postflight.read_bytes()) != {"absent": True}):
        raise ValueError("calibration differs from the pinned BF3 probe or allocation")
    pins = dict(scope_sha256=digest(scope_path), card_sha256=digest(card_path), postflight_sha256=digest(postflight))
    costs = primitive_costs(card["samples"], expected["cycle_frames"])
    timing = _verified_timing(directory, scope, card, pins)
    allowed = scope["platform"]["allowed_cpus"]
    if cpus != [allowed[0], allowed[-1]] or cpus[0] >= cpus[1]:
        raise ValueError("in-place admission must use the declared replay controller and last worker")
    return dict(input=expected, cpus=cpus, sdk_id=scope["sdk"]["Id"], ns_per_unit=costs,
                admission_mode=ADMISSION_IN_PLACE, **pins, **timing)


def verify_pipeline_probe_inputs(directory, receipt, table_profile):
    headers = admission_probe_headers(table_profile)
    command = directory / "build.command.json"
    if (not command.is_file() or digest(command) != receipt.get("build_command_sha256")
            or any(not (directory / name).is_file() or (directory / name).read_bytes() != contents.encode()
                   for name, contents in headers.items())):
        raise ValueError("restore the probe's pinned pipeline build inputs")
