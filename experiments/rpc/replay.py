"""Run and independently read back a group of confined RPC replay processes."""

from dataclasses import asdict
import json
from pathlib import Path
import tarfile
import zlib

from benchmark import BF3Unavailable, FailedTrial, TrialResult
from compiler.command_evidence import write_json
from compiler.reassembly import placement
from compiler.reassembly.cohort import COMPILED_HEADER, audit_epochs
from compiler.reassembly.target import FILES as BUILD_INPUTS, PLACED_KIND
from experiments.rpc.catalog import LOCALITY_SCHEMA, compiled_catalog
from experiments.common.replay import (ARCHIVE_LIMIT, ASSET_LIMIT, CONSOLE, ConfinedReplay,
                                          digest, file_path, unpack)


PROTOCOL = "finite-rpc-compiled-repeated-processes-v1"
EPOCH_RUNNER = rf'''
import hashlib, json, struct, subprocess, sys, time
from pathlib import Path

epochs = int(sys.argv[1])
argv = sys.argv[2:]
capture = Path(argv[2])
header = struct.Struct("{COMPILED_HEADER.format}")
records = []
for epoch in range(epochs):
    witness = capture if epoch == 0 else Path("epoch.bin")
    command = list(argv)
    command[2] = str(witness)
    before = time.monotonic_ns()
    subprocess.run(command, check=True)
    wall_ns = time.monotonic_ns() - before
    raw = witness.read_bytes()
    *_, elapsed = header.unpack_from(raw)
    if raw[:4] != b"RPCP" or not 0 < elapsed <= wall_ns:
        raise ValueError("invalid RPC process interval")
    checksum = hashlib.sha256(raw[:header.size-8] + raw[header.size:]).hexdigest()
    records.append(dict(elapsed_ns=elapsed, wall_ns=wall_ns, sha256=checksum))
    if epoch:
        witness.unlink()
Path("epochs.json").write_text(json.dumps(records))
'''


def _arm_assets(binary, workload, receipt):
    if digest(binary) != receipt.get("binary_sha256"):
        raise ValueError("RPC executable differs from the Arm build receipt")
    if (len(binary) > ASSET_LIMIT or binary[:6] != b"\x7fELF\x02\x01"
            or binary[16:18] not in (b"\x02\x00", b"\x03\x00") or binary[18:20] != b"\xb7\x00"):
        raise ValueError("RPC replay requires an AArch64 executable")
    return {name: dict(sha256=digest(raw), size=len(raw)) for name, raw in (("forward.elf", binary), ("input.bin", workload))}


class CompiledRpcReplayRunner(ConfinedReplay):
    protocol_id = PROTOCOL

    output_files = (*CONSOLE, "witness.bin", "epochs.json")

    @classmethod
    def from_config(cls, config, evidence):
        if config.get("feature_schema", LOCALITY_SCHEMA) != LOCALITY_SCHEMA:
            raise ValueError("RPC replay requires the descriptor locality feature schema")
        return cls(config["workload"], config["native"], config["placements"], config["builds"],
                   config["environment_id"], evidence, ssh=config["ssh"], hostname=config["hostname"],
                   directory=config["directory"], cpus=config["cpus"], epochs=config.get("epochs", 2))

    def __init__(self, workload, native, placements, builds, environment_id, evidence, *,
                 ssh, hostname, directory, cpus, epochs=5, env=None):
        self.cpu_order = tuple(cpus)
        super().__init__(environment_id, evidence, ssh=ssh, hostname=hostname,
                         directory=directory, cpus=self.cpu_order, env=env)
        if type(epochs) is not int or not 1 <= epochs <= 5:
            raise ValueError("declare one to five complete processes per RPC measurement")
        self.epochs = epochs
        self.input = Path(workload).read_bytes()
        placements = Path(placements)
        catalog_sha256 = digest((placements / "placements.json").read_bytes())
        native = Path(native)
        owner_plans = placement.read(placements, native)
        self.catalog = compiled_catalog(self.input, owner_plans, self.cpu_order)
        self.workload_id = "rpc/" + self.catalog["input_sha256"]
        self.rows = {row["id"]: row for row in self.catalog["candidates"]}
        choices = {row["id"]: row for row in owner_plans["layouts"]}
        if set(builds) != set(choices):
            raise ValueError("supply one compiled executable per generated RPC ownership layout")
        expected_inputs = {name: digest((native / name).read_bytes()) for name in BUILD_INPUTS}
        self.bindings, sdks, workers = {}, set(), set()
        for key, path in builds.items():
            path = Path(path)
            raw = (path / "arm-build.json").read_bytes()
            receipt = json.loads(raw)
            if (receipt.get("kind") != PLACED_KIND or receipt.get("layout") != choices[key]
                    or receipt.get("placement_catalog_sha256") != catalog_sha256
                    or receipt.get("source_build_sha256") != owner_plans["native"]["receipt_sha256"]
                    or receipt.get("inputs") != expected_inputs or receipt["image"]["Architecture"] != "arm64"):
                raise ValueError("RPC executable receipt differs from its generated ownership plan")
            binary = (path / "forward.elf").read_bytes()
            assets = _arm_assets(binary, self.input, receipt)
            self.bindings[key] = dict(binary=binary, build_sha256=digest(raw), assets=assets)
            sdks.add((receipt["image"]["Id"], receipt.get("sysroot_sha256")))
            workers.add(receipt["worker_object_sha256"])
        if len(sdks) != 1 or len(workers) != 1:
            raise ValueError("compiled RPC layouts must share the target SDK and admission object")

    def manifest(self, candidate):
        if candidate not in self.rows:
            raise ValueError("candidate is outside the compiled RPC catalog")
        row = self.rows[candidate]
        build = self.bindings[row["placement_id"]]
        return dict(candidate_id=candidate, workload_id=self.workload_id, protocol_id=self.protocol_id,
                    environment_id=self.environment_id, layout=row["layout"], owner_major=row["owner_major"],
                    placement_id=row["placement_id"], cpus=list(self.cpu_order[:row["layout"][0] + 1]),
                    assets=build["assets"], epochs=self.epochs, target_build_sha256=build["build_sha256"],
                    worker_sha256=self.catalog["worker_sha256"])

    def _payload(self, spec):
        return self.bindings[spec["placement_id"]]["binary"] + self.input

    def _manifest(self, request, raw):
        expected = self.manifest(request.candidate_id)
        if (digest(raw) != request.artifact_sha256 or json.loads(raw) != expected
                or request.workload_id != self.workload_id or request.protocol_id != self.protocol_id):
            raise ValueError("RPC deployment differs from the issued trial")
        return expected

    def _job(self, request, spec):
        owners, depth, publish, retire = spec["layout"]
        argv = ["./forward.elf", "input.bin", "witness.bin", str(owners), str(depth), "--batches",
                str(publish), str(retire), *map(str, spec["cpus"])]
        return dict(attempt_id=request.attempt_id,
                    request_sha256=digest(json.dumps(asdict(request), sort_keys=True).encode()),
                    directory=self.directory, hostname=self.hostname, cpus=spec["cpus"],
                    assets=spec["assets"],
                    argv=["timeout", "-k", "2s", "14s", "sh", "-c", 'printf "%s\\n" "$$" > dut.pid && exec "$@"',
                          "rpc", "python3", "-c", EPOCH_RUNNER, str(self.epochs), *argv])

    def measure(self, request):
        location = self._location(request)
        if location.exists():
            raise RuntimeError("attempt already reserved. Reconcile its RPC evidence")
        try:
            raw = file_path(request.artifact_uri).read_bytes()
            spec = self._manifest(request, raw)
        except (OSError, TypeError, ValueError) as error:
            raise BF3Unavailable(str(error)) from error
        self._launch(location, self._job(request, spec), self._payload(spec), raw)
        self.ensure_response(request)
        result, record = self._readback(request)
        write_json(location / "audit.json", record)
        return result

    def readback(self, request):
        return self._readback(request)[0]

    def _readback(self, request):
        location = self._location(request)
        spec = self._manifest(request, (location / "deployment.json").read_bytes())
        if json.loads((location / "job.json").read_bytes()) != self._bound_job(self._job(request, spec)):
            raise ValueError("retained RPC launch differs from the issued deployment")
        receipt, _ = self._receipt(location)
        pid, dut, code, wall = (receipt[key] for key in ("guard_pid", "dut_pid", "exit", "target_wall_ns"))
        if pid is None and code is None and wall is None and receipt["error"]:
            raise BF3Unavailable(receipt["error"])
        if (type(pid) is not int or pid <= 0 or type(code) is not int or not 0 <= code <= 127
                or type(wall) is not int or wall <= 0
                or (dut is not None and (type(dut) is not int or dut <= 0))
                or (code == 0 and dut is None)):
            raise RuntimeError("cannot establish the complete RPC process group. Reconcile the issued attempt")
        common = dict(request=request, environment_id=self.environment_id, evidence_uri=location.as_uri(),
                      target_runs=0 if code else self.epochs, target_seconds=wall / 1e9)
        if code or receipt["error"] is not None:
            reason = receipt["error"] or f"RPC process group exited {code}; complete epoch count is unavailable"
            return FailedTrial(**common, reason=reason), dict(status="failed", reason=reason)
        try:
            with self.archive_path(location).open("rb") as stream:
                archive = stream.read(ARCHIVE_LIMIT + 1)
            if len(archive) > ARCHIVE_LIMIT or digest(archive) != receipt["archive_sha256"]:
                raise ValueError("RPC archive differs from the terminal receipt")
            output = unpack(archive, self.output_files)
            if output["exit"] != b"0\n" or output["dut.stderr"]:
                raise ValueError("RPC process group reported an error")
            owners, depth, publish, retire = spec["layout"]
            result = audit_epochs(self.input, output["witness.bin"], owners, depth, spec["cpus"],
                                  (publish, retire), json.loads(output["epochs.json"]), self.epochs, wall,
                                  owner_major=spec["owner_major"])
        except (EOFError, TypeError, ValueError, tarfile.TarError, zlib.error) as error:
            return FailedTrial(**common, reason=str(error)), dict(status="failed", reason=str(error))
        return TrialResult(**common, correct=True, throughput_pps=result["fragments_per_second"],
                           loss_fraction=0, p99_latency_us=None), dict(status="passed", **result)
