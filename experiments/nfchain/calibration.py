"""Build and collect the ordered NFChain classifier's BF3 calibration."""

import argparse
import fcntl
import json
from pathlib import Path
import subprocess
from time import monotonic_ns
from uuid import uuid4

from benchmark import TrialRequest
from compiler.command_evidence import command, digest, executable, replace_json, write_json
from compiler.dpdk.contract import VERSION, target
from compiler.nfchain import cross_sdk
from compiler.nfchain.pipeline_binding import admission_probe_headers
from compiler.nfchain.app_contract import PAYLOAD_SIGNATURE_SOURCES, TABLE_CAPACITIES, WIDE_TABLE_PROFILE
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_CONTRACT
from experiments.nfchain.ordered_analytical import (
    ADMISSION_IN_PLACE, PROBE_SOURCES, ROOT, calibration_input, primitive_costs,
    probe_sources_match, projection, verify_calibration, verify_pipeline_probe_inputs,
)
from experiments.common.replay import ARCHIVE_LIMIT, ASSET_LIMIT, ConfinedReplay, digest as bytes_digest, unpack


KIND = "nfchain-keyed-calibration-v1"
SOURCES = (*PROBE_SOURCES, *PAYLOAD_SIGNATURE_SOURCES)
PLATFORM_FIELDS = ("hostname", "machine", "libc", "allowed_cpus")


def _read(path):
    return json.loads(path.read_bytes())


def _source_hashes():
    return {name: digest(ROOT / name) for name in SOURCES}


def _cross_command(directory, sdk, clang, profile, *, run_probes=False):
    cflags, libraries = cross_sdk.dpdk_flags(directory, sdk, run_probes=run_probes)
    driver, system = cross_sdk.arm_link_parts(clang, sdk["sysroot"], sdk["linker"], sdk["libgcc"])
    source = ROOT / "compiler"
    files = ("analytical_probe.c", "runtime.c", "tables.c", "payload_signature.c")
    return [*driver, "-D_GNU_SOURCE", "-DNFCHAIN_PIPELINE=1",
            f"-DNFCHAIN_TABLE_CAPACITY={TABLE_CAPACITIES[profile]}",
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
            "-fdata-sections", "-pthread", f"-I{source}", f"-I{directory}", *cflags,
            *(str(source / "nfchain" / name) for name in files), "-Wl,--gc-sections",
            *libraries, "-Wl,--no-export-dynamic", *system, "-o", str(directory / "analytical-probe")]


def build(directory, workload, sdk, *, clang="clang"):
    directory = directory.resolve()
    cross = cross_sdk.bind(sdk, sdk["image"])
    clang = executable(clang)
    compiler_sha256 = digest(clang)
    image = {"Id": cross["image"], "Architecture": "arm64", "Os": "linux"}
    directory.mkdir(mode=0o700)
    started = monotonic_ns()
    projected = calibration_input(workload, directory / "analytical_input.h")
    profile = projected.get("table_profile")
    if (projected.get("program_contract") != PAYLOAD_SIGNATURE_CONTRACT or profile != WIDE_TABLE_PROFILE):
        raise ValueError("expected an admitted keyed classifier workload")
    write_json(directory / "projection.json", projected)
    for name, contents in admission_probe_headers(profile).items():
        (directory / name).write_text(contents)
    projection_ns = monotonic_ns() - started
    sources = _source_hashes()
    started = monotonic_ns()
    argv = _cross_command(directory, cross, clang, profile, run_probes=True)
    command(directory, "build", argv, timeout_seconds=90)
    build_ns = monotonic_ns() - started
    binary = directory / "analytical-probe"
    target(binary)
    if _source_hashes() != sources:
        raise ValueError("probe sources changed during the build")
    record = dict(sdk=image, source_sha256=sources, binary_sha256=digest(binary), dpdk_version=VERSION,
                  projection_sha256=digest(directory / "projection.json"), table_profile=profile,
                  host_projection_ns=projection_ns, host_build_ns=build_ns, admission_mode=ADMISSION_IN_PLACE,
                  build_command_sha256=digest(directory / "build.command.json"))
    if cross_sdk.bind(sdk, sdk["image"]) != cross or digest(clang) != compiler_sha256:
        raise ValueError("the Arm SDK or Clang changed during the calibration build")
    record.update(cross_sdk=cross, compiler={"path": clang, "sha256": compiler_sha256})
    write_json(directory / "build.json", record)
    return record


def _verify_build(directory, workload):
    directory = directory.resolve(strict=True)
    record = _read(directory / "build.json")
    admission_mode = record["admission_mode"]
    header, projected = projection(workload)
    profile = projected.get("table_profile")
    binary = directory / "analytical-probe"
    target(binary)
    sdk = record["sdk"]
    executed = _read(directory / "build.command.json")
    argv = executed["argv"]
    verify_pipeline_probe_inputs(directory, record, profile)
    cross = record["cross_sdk"]
    compiler = record["compiler"]
    config = {key: value for key, value in cross.items() if key != "tools_sha256"}
    if (admission_mode != ADMISSION_IN_PLACE or cross_sdk.bind(config, sdk["Id"]) != cross
            or digest(compiler["path"]) != compiler["sha256"]
            or argv != _cross_command(directory, cross, compiler["path"], profile)):
        raise ValueError("restore the probe's original cross build command and SDK")
    if (sdk["Architecture"] != "arm64" or sdk["Os"] != "linux" or executed["returncode"] != 0
            or profile != record["table_profile"]
            or record["dpdk_version"] != VERSION or record["source_sha256"].keys() != set(SOURCES)
            or not probe_sources_match(record["source_sha256"], SOURCES)
            or binary.stat().st_size > ASSET_LIMIT
            or record["binary_sha256"] != digest(binary)
            or record["projection_sha256"] != digest(directory / "projection.json")
            or _read(directory / "projection.json") != projected
            or (directory / "analytical_input.h").read_bytes() != header):
        raise ValueError("restore the probe, build receipt and exact cohort from the recorded build")
    return record, projected


def _collect(directory, workload, config):
    build_record, projected = _verify_build(directory, workload)
    reported = _read(Path(config["platform_report"]))
    platform = {key: reported[key] for key in PLATFORM_FIELDS}
    cores = platform["allowed_cpus"]
    ssh = config["ssh"]
    if (platform["machine"] != "aarch64"
            or any(not isinstance(platform[key], str) or not platform[key].strip() for key in ("hostname", "libc"))
            or not isinstance(cores, list) or len(cores) < 2
            or any(type(cpu) is not int or cpu < 0 for cpu in cores) or len(set(cores)) != len(cores)
            or not isinstance(ssh, list) or not ssh or any(not isinstance(arg, str) or not arg for arg in ssh)):
        raise ValueError("declare the approved Arm allocation and SSH argument array")
    parent = config["target_parent"]
    cpus = [cores[0], cores[-1]]
    if build_record.get("admission_mode") == ADMISSION_IN_PLACE and cpus[0] >= cpus[1]:
        raise ValueError("the replay controller CPU must precede the last worker CPU in numeric order")
    bound = dict(platform=platform, target_parent=parent, cpus=cpus, build_sha256=digest(directory / "build.json"))
    attempt = directory / "attempt.json"
    if attempt.exists():
        record = _read(attempt)
        if {key: record[key] for key in bound} != bound:
            raise ValueError("restore the site and recorded calibration build before resuming")
    else:
        record = dict(bound, id=uuid4().hex)
        replace_json(attempt, record)
    if (directory / "timing.json").is_file():
        return verify_calibration(directory, workload)

    replay = ConfinedReplay(KIND, directory, ssh=ssh, hostname=platform["hostname"], directory=parent, cpus=cores)
    request = TrialRequest(record["id"], KIND, digest(attempt), attempt.as_uri(),
                           build_record["projection_sha256"], KIND)
    location = replay._location(request)
    if not location.exists():
        data = (directory / "analytical-probe").read_bytes()
        job = dict(attempt_id=request.attempt_id, directory=replay.directory, hostname=replay.hostname, cpus=cpus,
                   assets={"forward.elf": dict(size=len(data), sha256=build_record["binary_sha256"])},
                   argv=["timeout", "-k", "2s", "10s", "taskset", "-c", ",".join(map(str, cpus)), "./forward.elf"])
        replay._launch(location, job, data, attempt.read_bytes())
    receipt = replay.ensure_response(request)

    postflight = location / "postflight-timing.json"
    if postflight.is_file():
        postflight_ns = _read(postflight)["elapsed_ns"]
    else:
        started = monotonic_ns()
        replay.acknowledge(request)
        postflight_ns = monotonic_ns() - started
        replace_json(postflight, {"elapsed_ns": postflight_ns})
    if (receipt["error"] is not None or receipt["exit"] != 0 or not receipt["guard_pid"]
            or not (location / "transport.json").is_file()
            or (location / "recovered.stderr").exists()):
        raise ValueError("probe did not return an eligible foreground measurement. See the retained attempt")
    raw = location / "raw.tar.gz"
    if raw.stat().st_size > ARCHIVE_LIMIT:
        raise ValueError("probe archive exceeds its maximum size")
    archive = raw.read_bytes()
    if bytes_digest(archive) != receipt["archive_sha256"]:
        raise ValueError("probe archive was lost or altered. Its terminal reservation was cleared")
    output = unpack(archive)
    if output["exit"] != b"0\n":
        raise ValueError("probe archive and terminal disagree on foreground completion")
    samples = [json.loads(line) for line in output["dut.stdout"].splitlines()]
    primitive_costs(samples, projected["cycle_frames"])
    scope = dict(build_record, cpus=cpus, platform=platform, measurement="independent BF3 native software primitives")
    card = dict(cpus=cpus, binary_sha256=scope["binary_sha256"], returncode=0, removed=True, samples=samples,
                process_elapsed_ns=receipt["target_wall_ns"])
    wall_ns = _read(location / "transport.json")["wall_ns"]
    primitive_ns = sum(row["elapsed_ns"] for row in samples)
    if not 0 < primitive_ns <= card["process_elapsed_ns"] <= wall_ns:
        raise ValueError("probe timings disagree with its guard and transport receipt")
    write_json(directory / "card-scope.json", scope)
    write_json(directory / "card.json", card)
    write_json(directory / "postflight.json", {"absent": True})
    replace_json(directory / "timing.json", dict(
        host_projection_ns=scope["host_projection_ns"], host_build_ns=scope["host_build_ns"],
        primitive_ns=primitive_ns, target_process_ns=card["process_elapsed_ns"],
        transport_and_staging_ns=wall_ns, postflight_ns=postflight_ns,
        scope_sha256=digest(directory / "card-scope.json"), card_sha256=digest(directory / "card.json"),
        postflight_sha256=digest(directory / "postflight.json"),
    ))
    return verify_calibration(directory, workload)


def collect(directory, workload, config):
    directory = directory.resolve(strict=True)
    with (directory / "collect.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _collect(directory, workload, config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", type=Path)
    parser.add_argument("calibration", type=Path)
    operations = parser.add_subparsers(dest="operation", required=True)
    build_parser = operations.add_parser("build")
    build_parser.add_argument("--cross-sdk", type=Path, required=True)
    build_parser.add_argument("--clang", default="clang")
    operations.add_parser("collect").add_argument("--config", type=Path, required=True)
    options = parser.parse_args()
    try:
        if options.operation == "build":
            result = build(options.calibration, options.workload, _read(options.cross_sdk),
                           clang=options.clang)
        else:
            result = collect(options.calibration, options.workload, _read(options.config))
    except subprocess.SubprocessError as error:
        recovery = ("check the Arm SDK and choose a fresh build directory" if options.operation == "build"
                    else "retain the directory and repeat collection to reconcile the attempt")
        parser.exit(2, f"Calibration subprocess failed ({type(error).__name__}). {recovery.capitalize()}.\n")
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as error:
        parser.exit(2, f"NFChain calibration failed with {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
