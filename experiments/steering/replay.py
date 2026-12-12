"""Confined BF3 steering replay with exact catalog and deployment readback."""

from dataclasses import asdict
from pathlib import Path
import json
import tarfile
import zlib

from benchmark import BF3Unavailable, FailedTrial, TrialResult
from compiler.command_evidence import write_json
from compiler.steering.arm import replay_sources
from compiler.steering.cohort import EVENT, population
from compiler.steering.placement import catalog
from experiments.common.replay import ConfinedReplay, digest, unpack


PROTOCOL = "steering-source-scoped-single-pass-v1"
def encoded(value):
    return json.dumps(value, sort_keys=True, allow_nan=False).encode()


class SteeringReplay(ConfinedReplay):
    """Replay a verified Arm build on the signed steering input ABI."""

    archive_limit = 64 * 1024

    @classmethod
    def from_config(cls, site, evidence, *, epochs):
        return cls(site["workload"], site["native"], site["arm"], site["cache_line_bytes"],
                   site["environment_id"], evidence, ssh=site["ssh"], hostname=site["hostname"],
                   directory=site["directory"], cpus=site["cpus"], epochs=epochs)

    def __init__(self, workload, native, arm, cache_line_bytes, environment_id, evidence, *,
                 ssh, hostname, directory, cpus, epochs=12, env=None):
        cpus = tuple(cpus)
        super().__init__(environment_id, evidence, ssh=ssh, hostname=hostname, directory=directory, cpus=cpus, env=env)
        if type(epochs) is not int or not 1 <= epochs <= 128:
            raise ValueError("declare a positive bounded steering epoch count")
        self.cpu_order = cpus
        self.input = Path(workload).read_bytes()
        counts, unscoped = population(self.input)
        self.catalog = catalog(native, digest(self.input), counts, unscoped, self.cpu_order, cache_line_bytes)
        self.input_asset = dict(size=len(self.input), sha256=self.catalog["input_sha256"])
        self.rows = {row["id"]: row for row in self.catalog["candidates"]}
        self.workload_id = "steering/" + self.catalog["input_sha256"]
        self.protocol_id = PROTOCOL
        self.epochs = epochs
        self.arm = Path(arm)
        receipt = json.loads((self.arm/"build.json").read_bytes())
        if receipt.get("sources") != replay_sources():
            raise ValueError("rebuild the steering Arm executables with this checkout before replay")
        if (receipt["worker_sha256"] != self.catalog["worker_sha256"]
                or receipt["cache_line_bytes"] != cache_line_bytes):
            raise ValueError("steering Arm builds require the admitted worker and cache geometry")
        self.binaries = {}
        self.binary_assets = {}
        for stride in {row["depth_stride_bytes"] for row in self.rows.values()}:
            binary = (self.arm/f"steering-{stride}.elf").read_bytes()
            checksum = digest(binary)
            if (checksum != receipt["binary_sha256"][str(stride)]
                    or binary[:6] != b"\x7fELF\x02\x01" or binary[18:20] != b"\xb7\x00"
                    or int.from_bytes(binary[24:32], "little") == 0):
                raise ValueError("steering replay requires an admitted AArch64 executable")
            self.binaries[stride] = binary
            self.binary_assets[stride] = dict(size=len(binary), sha256=checksum)

    def manifest(self, candidate):
        row = self.rows[candidate]
        cpus = list(self.cpu_order[:row["workers"]+1])
        assets = {"forward.elf": self.binary_assets[row["depth_stride_bytes"]].copy(),
                  "input.bin": self.input_asset.copy()}
        return dict(candidate_id=candidate, workload_id=self.workload_id, protocol_id=PROTOCOL,
                    environment_id=self.environment_id, assets=assets, cpus=cpus, epochs=self.epochs,
                    assignment=row["assignment"], depth_stride_bytes=row["depth_stride_bytes"],
                    lookahead=row["lookahead"], owner_events=row["owner_events"])

    def deployment(self, candidate):
        pin = digest(encoded(self.manifest(candidate)))
        return dict(uri=f"urn:sha256:{pin}", sha256=pin)

    def _checked_manifest(self, request, raw):
        spec = self.manifest(request.candidate_id)
        if (digest(raw) != request.artifact_sha256 or request.artifact_uri != f"urn:sha256:{request.artifact_sha256}"
                or json.loads(raw) != spec
                or request.workload_id != self.workload_id or request.protocol_id != PROTOCOL):
            raise ValueError("steering deployment differs from the issued trial")
        return spec

    def _job(self, request, spec):
        cpus = list(map(str, spec["cpus"]))
        argv = ["timeout", "-k", "1s", "8s", "sh", "-c", 'printf "%s\\n" "$$" > dut.pid && exec "$@"',
                "steering", "taskset", "-c", ",".join(cpus), "./forward.elf", "input.bin",
                spec["assignment"], str(spec["epochs"]), str(spec["lookahead"]), *cpus]
        return dict(attempt_id=request.attempt_id, hostname=self.hostname, directory=self.directory,
                    cpus=spec["cpus"], assets=spec["assets"], argv=argv)

    def measure(self, request):
        location = self._location(request)
        try:
            raw = encoded(self.manifest(request.candidate_id))
            spec = self._checked_manifest(request, raw)
        except (OSError, TypeError, ValueError, KeyError) as exc:
            raise BF3Unavailable(str(exc)) from exc
        binary = self.binaries[spec["depth_stride_bytes"]]
        self._launch(location, self._job(request, spec), binary+self.input, raw)
        self.ensure_response(request)
        result, audit = self._readback(request)
        write_json(location/"audit.json", audit)
        return result

    def readback(self, request):
        return self._readback(request)[0]

    def recover(self, request):
        if not self.launch_attempted(request):
            raise BF3Unavailable("steering launch did not reach SSH")
        self.ensure_response(request)
        return self.readback(request)

    def _readback(self, request):
        location = self._location(request)
        spec = self._checked_manifest(request, (location/"deployment.json").read_bytes())
        if json.loads((location/"job.json").read_bytes()) != self._bound_job(self._job(request, spec)):
            raise ValueError("steering launch differs from the verified deployment")
        receipt, _ = self._receipt(location)
        if receipt["guard_pid"] is None and receipt["exit"] is None and receipt["error"]:
            raise BF3Unavailable(receipt["error"])
        if (any(type(receipt[key]) is not int or receipt[key] <= 0
                for key in ("guard_pid", "dut_pid", "target_wall_ns")) or type(receipt["exit"]) is not int):
            raise ValueError("steering trial has no complete foreground receipt")
        common = dict(request=request, environment_id=self.environment_id, evidence_uri=location.as_uri(),
                      target_runs=1, target_seconds=receipt["target_wall_ns"]/1e9)
        try:
            if receipt["exit"] != 0 or receipt["error"] is not None:
                raise ValueError(receipt["error"] or f"steering process exited {receipt['exit']}")
            steady, single, elapsed, routing = self._check_output(location, spec, receipt)
        except (EOFError, TypeError, ValueError, KeyError, tarfile.TarError, zlib.error) as exc:
            result = FailedTrial(**common, reason=str(exc))
            return result, dict(result=asdict(result))
        result = TrialResult(**common, correct=True, throughput_pps=single, loss_fraction=0, p99_latency_us=None)
        return result, dict(result=asdict(result), steady_events_per_second=steady, single_pass_events_per_second=single,
                            replay_ns=elapsed, routing_ns=routing)

    def _check_output(self, location, spec, receipt):
        with self.archive_path(location).open("rb") as stream:
            archive = stream.read(self.archive_limit + 1)
        if len(archive) > self.archive_limit or digest(archive) != receipt["archive_sha256"]:
            raise ValueError("steering output differs from the terminal receipt")
        output = unpack(archive)
        if output["exit"] != b"0\n" or output["dut.stderr"]:
            raise ValueError("steering replay reported a process error")
        return self.check_observation(spec, json.loads(output["dut.stdout"]), receipt["target_wall_ns"])

    def check_observation(self, spec, observed, wall_ns):
        observed = observed.copy()
        elapsed, routing = observed.pop("elapsed_ns"), observed.pop("routing_ns")
        epochs = spec["epochs"]
        expected = dict(events=len(self.input)//EVENT.size, epochs=epochs, workers=len(spec["cpus"])-1,
                        lookahead=spec["lookahead"], depth_stride_bytes=spec["depth_stride_bytes"],
                        cpu_map=spec["cpus"], owner_events=spec["owner_events"], verified=True)
        if (observed != expected or observed["verified"] is not True or type(elapsed) is not int
                or type(routing) is not int or min(elapsed, routing) <= 0
                or elapsed + routing > wall_ns):
            raise ValueError("steering output, placement or timing differs from the replay contract")
        steady = expected["events"]*epochs*1e9/elapsed
        single = expected["events"]*1e9/(elapsed/epochs+routing)
        return steady, single, elapsed, routing
