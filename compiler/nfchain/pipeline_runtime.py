"""Link and verify a generated NFChain pipeline against the pinned Arm SDK."""

from functools import partial
import json
from pathlib import Path
import re
import shutil
import time

from compiler.command_evidence import command, digest, executable, same_json, write_json
from compiler.dpdk.contract import mixed_radix_worker_calls, target
from compiler.nfchain import app_contract, cross_sdk


ROOT = Path(__file__).resolve().parents[2]
LINK_KIND = "nfchain-pipeline-software-link-v1"
BUILD_SOURCES = ("compiler/command_evidence.py", "compiler/resource_profile.py", "compiler/dpdk/contract.py",
                 "compiler/nfchain/app_contract.py", "compiler/nfchain/cross_sdk.py",
                 "compiler/nfchain/pipeline_runtime.py")


def read(path):
    return json.loads(path.read_bytes())


def output_hashes(directory):
    files = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("evidence must contain only regular files and directories")
        if path.is_file() and path != directory / "verification.json":
            files[path.relative_to(directory).as_posix()] = digest(path)
    return files


def pipeline_worker_calls(packets, replicas, stage_keys=None, *, repeats=1):
    """Count admitted packet visits using the stage's declared routing key."""
    calls = mixed_radix_worker_calls(len(packets) * repeats, replicas)
    if stage_keys is None:
        return calls
    if (type(stage_keys) is not list or len(stage_keys) != len(replicas)
            or any(key not in (None, "fid", "source", "port") for key in stage_keys)):
        raise ValueError("invalid pipeline stage routing keys")

    from compiler.nfchain.contract import MASK32, packet_fields

    packet_keys = []
    for frame in packets:
        _, ip, tcp = packet_fields(frame)
        packet_keys.append(dict(fid=(ip[6] + ip[7] + tcp[0] + tcp[1]) & MASK32,
                                source=ip[6], port=tcp[0]))
    base = 0
    for copies, key in zip(replicas, stage_keys, strict=True):
        if key is not None:
            stage_calls = [0] * copies
            for keys in packet_keys:
                stage_calls[keys[key] % copies] += 1
            calls[base:base + copies] = [count * repeats for count in stage_calls]
        base += copies
    return calls


def _link(plan, selected, sha256, directory, *, sdk, cc, bind_worker):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True)
    inputs = directory / "inputs"
    (directory / "outputs").mkdir()
    proof = bind_worker(plan, selected, sha256, inputs)
    sources = (*app_contract.SOURCE_NAMES, *app_contract.payload_signature_sources(proof.get("program_contract")))
    for name in sources:
        destination = inputs / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    shutil.copyfile(Path(selected) / "generated.ll", inputs / "generated.ll")
    _validate_binding(directory, proof)

    worker = inputs / "worker.aarch64.o"
    codegen = executable(cc)
    codegen_sha256 = digest(codegen)
    started = time.monotonic_ns()
    command(directory, "codegen", [codegen, "--target=aarch64-linux-gnu", "-O2", "-c",
                                   str(inputs / "generated.ll"), "-o", str(worker)])
    codegen_ns = time.monotonic_ns() - started
    if digest(codegen) != codegen_sha256:
        raise ValueError("cross-codegen executable changed")
    target(worker, object_file=True)
    write_json(directory / "codegen.json", dict(sha256=codegen_sha256, duration_ns=codegen_ns))
    cross_sdk.link(directory, proof, sdk, codegen)
    image = dict(Id=sdk["image"], Os="linux", Architecture="arm64")
    result = dict(kind=LINK_KIND, binding=proof, image=image, cross_sdk=sdk, files_sha256=output_hashes(directory),
                  **_cross_link_facts(directory, proof, image, sdk))
    write_json(directory / "verification.json", result)
    return result


def link(plan, selected, sha256, directory, *, cc, cross_sdk):
    from compiler.nfchain.pipeline_binding import bind

    return _link(plan, selected, sha256, directory, sdk=cross_sdk, cc=cc, bind_worker=bind)


def link_graph(plan, plan_sha256, selected, sha256, directory, *, cc, cross_sdk):
    from compiler.nfchain.graph.materialize import bind

    return _link(plan, selected, sha256, directory, sdk=cross_sdk, cc=cc,
                 bind_worker=partial(bind, plan_sha256=plan_sha256))


def _cross_link_facts(directory, binding, image, sdk):
    if image != dict(Id=sdk["image"], Os="linux", Architecture="arm64"):
        raise ValueError("cross link receipt differs from the calibrated Linux/Arm SDK")
    _validate_binding(directory, binding)
    target(directory / "inputs/worker.aarch64.o", object_file=True)
    facts = cross_sdk.facts(directory, binding, sdk)
    codegen = read(directory / "codegen.json")
    if (type(codegen["duration_ns"]) is not int or codegen["duration_ns"] < 0
            or not re.fullmatch(r"[0-9a-f]{64}", codegen["sha256"])):
        raise ValueError("retained cross-codegen timing or tool digest is invalid")
    link_ns = facts.pop("link_ns")
    return dict(facts, phases_ns=dict(worker_codegen=codegen["duration_ns"], link=link_ns),
                codegen_sha256=codegen["sha256"])


def _validate_binding(directory, binding):
    for name, wanted in binding["files_sha256"].items():
        if digest(directory / "inputs" / name) != wanted:
            raise ValueError("retained pipeline build input differs from the binding")


def verify_link(directory, sha256):
    directory = Path(directory).resolve(strict=True)
    path = directory / "verification.json"
    if digest(path) != sha256:
        raise ValueError("pipeline link receipt differs from its pinned digest")
    record = read(path)
    if (record.get("kind") != LINK_KIND or "cross_sdk" not in record
            or output_hashes(directory) != record["files_sha256"]):
        raise ValueError("retained link evidence differs from the completed receipt")
    facts = _cross_link_facts(directory, record["binding"], record["image"], record["cross_sdk"])
    if not same_json({name: record.get(name) for name in facts}, facts):
        raise ValueError("pipeline link receipt differs from its retained toolchain evidence")
    return record
