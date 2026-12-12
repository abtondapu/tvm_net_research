"""Settle an on-card replay in the tuning journal after independent audit."""

from dataclasses import asdict
from hashlib import sha256
from io import BytesIO
import json
from math import isclose
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from benchmark import BF3Unavailable, FailedTrial, TrialResult
from compiler import resource_profile as profiles
from compiler.dpdk.contract import mixed_radix_worker_calls
from compiler.nfchain.app_contract import TABLE_CAPACITIES
from compiler.command_evidence import same_json
from compiler.nfchain.payload_contract import PayloadSignatureOracle
from compiler.nfchain.pcap import MAX_PCAP_PRELOAD, pcap_frames
from experiments.nfchain.card_replay import check_in_place, replay_allocation, replay_arguments, write_json
from experiments.nfchain import replay_input
from experiments.nfchain.staged_replay import MAX_ARCHIVE_BYTES, read_archive
from experiments.common.replay import file_path
from search.session import UnresolvedAttempt


MANIFEST = "nfchain-card-deployment-v1"
PIPELINE_PROTOCOL = "nfchain-card-pcap-completion-v7"
ROUTED_TIMEOUT_SECONDS = 8


def validate_worker_calls(stderr, cpus, unused_lcore, expected_calls):
    rows = [json.loads(line) for line in stderr.splitlines()
            if line.lstrip().startswith("{") and '"alkali-dpdk-worker-calls"' in line]
    if len(rows) != len(cpus) - 1:
        raise ValueError("missing or duplicated actual worker diagnostics")
    for worker, (record, calls, cpu) in enumerate(zip(rows, expected_calls, cpus[1:], strict=True)):
        lcore = worker + 1
        expected = dict(schema_version=1, kind="alkali-dpdk-worker-calls", worker=worker, lcore=lcore,
                        calls=calls, successful_calls=calls, observed_lcore=lcore if calls else unused_lcore,
                        observed_cpu=cpu if calls else -1)
        if not same_json(record, expected):
            raise ValueError("actual worker visits differ")


def _audit_routed_records(read, role, transcript, record, deployment, count, *, expected_calls, unused_lcore):
    replicas, cpus, mode = (deployment[key] for key in ("replicas", "cpus", "mode"))
    if (mode != "pipeline" or not replay_allocation(mode, replicas) or len(cpus) != 1 + sum(replicas)
            or any(type(n) is not int or n < 0 for n in cpus) or len(set(cpus)) != len(cpus)):
        raise ValueError("pipeline replay requires distinct CPUs and an admitted stage allocation")
    if len(expected_calls) != sum(replicas):
        raise ValueError("pipeline replay requires worker counts from the independent route oracle")
    assets = deployment["assets"]
    expected = {**deployment["input_sha256"], "binary": deployment["binary_sha256"]}
    if set(assets) != set(expected) or any(assets[key]["sha256"] != sha for key, sha in expected.items()):
        raise ValueError("routed replay assets differ from the deployment hashes")
    paths = [Path(assets[name]["path"]) for name in ("binary", "pcap", "tables")]
    argv = json.loads(read("dut.argv.json"))
    output = Path(argv[-3]).parent
    preload = deployment.get("pcap_preload", 0)
    want_argv = replay_arguments(*paths, output, cpus=cpus, replicas=replicas, mode=mode, frames=count,
                                 timeout_seconds=ROUTED_TIMEOUT_SECONDS, capture=role == "capture",
                                 pcap_preload=preload, in_place=deployment.get("in_place", False))
    if (output.name != role or any(not path.is_absolute() or ".." in path.parts for path in (*paths, output))
            or argv != want_argv):
        raise ValueError("routed replay invocation differs from the pinned software path")
    common = dict(schema_version=1, kind="alkali-nfchain-control", requested_rx=count,
                  pending_input=False, outstanding=0)
    events = []
    for name, phase, done in (("ready", "ready", False), ("started", "running", False),
                              ("cohort-ready", "running", True), ("stopping", "draining", True)):
        n = count if done else 0
        events.append(dict(common, event=name, phase=phase, cohort_ready=done, received=n, admitted=n, tx_accepted=n))
    if not same_json(transcript[:-1], events):
        raise ValueError("routed replay control records differ from the complete cohort protocol")
    stats = dict(ipackets=count, opackets=count, imissed=0, ierrors=0, oerrors=0, rx_nombuf=0)
    controller = dict(lcore=0, cpu=cpus[0])
    workers = [dict(worker=i, lcore=i+1, cpu=cpu) for i, cpu in enumerate(cpus[1:])]
    summary = transcript[-1]
    outstanding = summary["max_outstanding"]
    want_summary = dict(schema_version=1, kind="alkali-nfchain-controlled-forwarder", status="completed",
                        reason="coordinated-cohort-stopped", control="stdin-lines-v1", started=True,
                        stop_requested=True, cohort_ready=True, port=0, requested_rx=count,
                        timeout_ms=ROUTED_TIMEOUT_SECONDS * 1000, received=count, admitted=count, rejected=0,
                        tx_accepted=count, pending_cancelled=0, admitted_cancelled=0, max_outstanding=outstanding,
                        mode=mode, stage_counts=replicas, controller=controller, workers=workers, pmd_stats=stats)
    if preload:
        want_summary["pcap_preload"] = preload
    want_summary["table_capacity"] = TABLE_CAPACITIES[deployment["table_profile"]]
    if (type(outstanding) is not int or not 1 <= outstanding <= profiles.get().contexts
            or not same_json(summary, want_summary)):
        raise ValueError("routed replay summary differs from the admitted counters and CPU placement")
    stderr = read("dut.stderr").decode()
    validate_worker_calls(stderr, cpus, unused_lcore, expected_calls)
    try:
        check_in_place(stderr, count, in_place=deployment.get("in_place", False))
    except ValueError as error:
        raise ValueError(f"{role} replay failed with {error}") from error
    ports = [json.loads(line) for line in stderr.splitlines()
             if line.lstrip().startswith("{") and '"alkali-dpdk-port"' in line]
    port = dict(schema_version=1, kind="alkali-dpdk-port", port=0, name="net_pcap0", driver="net_pcap",
                rx_queues=1, tx_queues=1, configured_rx_offloads=0, configured_tx_offloads=0)
    if len(ports) != 1 or not same_json({key: ports[0].get(key) for key in port}, port):
        raise ValueError("routed replay did not observe the expected software PMD")
    startup, teardown = record["startup_ns"], record["teardown_ns"]
    if (type(startup) is not int or type(teardown) is not int or min(startup, teardown) <= 0
            or startup + record["elapsed_ns"] + teardown > ROUTED_TIMEOUT_SECONDS * 1_000_000_000):
        raise ValueError("routed replay has invalid startup or process wall time")
    return {name: record[name] for name in ("startup_ns", "elapsed_ns", "start_ack_ns", "teardown_ns")}


class ReplayWorkload:
    def __init__(self, prepared, timed_frames, capture_frames, *, timed_repeats, pipeline_lcore):
        manifest, cycle, tables = replay_input.load(Path(prepared))
        self.table_profile = manifest["table_profile"]
        identity = dict(manifest, timed_frames=timed_frames)
        self.id = "nfchain-explicit/" + sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        self.program_contract = manifest["program_contract"]
        if not 0 < capture_frames < timed_frames or capture_frames != len(cycle) or capture_frames > MAX_PCAP_PRELOAD:
            raise ValueError("replay requires one complete captured cycle within the table profile limit")
        if type(timed_repeats) is not int or timed_repeats != 3 or timed_frames % len(cycle):
            raise ValueError("pipeline replay requires three timed launches of complete cycles")
        if type(pipeline_lcore) is not int or pipeline_lcore <= 5:
            raise ValueError("pipeline replay requires the SDK idle lcore value")
        self.protocol_id = PIPELINE_PROTOCOL
        self._cycle = tuple(cycle)
        self._unused_lcore = pipeline_lcore
        self._routes = {}
        self.timed_roles = ("timed-1", "timed-2", "timed-3")
        self.frames = {"capture": capture_frames, **dict.fromkeys(self.timed_roles, timed_frames)}
        self.timed_frames = timed_frames
        self.pcap_preload = len(cycle)
        self.inputs = {"pcap": manifest["files"]["offered.pcap"], "tables": manifest["files"]["tables.bin"]}
        self.state = {}
        self.capture = []
        self.table_capacity = TABLE_CAPACITIES[self.table_profile]
        oracle = PayloadSignatureOracle(tables, capacity=self.table_capacity)
        checkpoints = {capture_frames, timed_frames}
        for ordinal in range(timed_frames):
            observed = oracle.step(cycle[ordinal % len(cycle)])
            count = ordinal + 1
            if count <= capture_frames:
                self.capture.append(bytes.fromhex(observed["output_hex"]))
            if count in checkpoints:
                self.state[count] = [[
                    [row["key"], row["value"]] for row in table["entries"]
                ] for table in oracle.snapshot()]

    def validate_preload(self, deployment):
        preload = deployment.get("pcap_preload", 0)
        if type(preload) is not int or preload != self.pcap_preload:
            raise ValueError("PCAP preload must match the replay protocol and verified cycle length")
        if deployment.get("table_profile") != self.table_profile:
            raise ValueError("deployment table profile differs from the replay workload")
        if deployment.get("program_contract") != self.program_contract:
            raise ValueError("deployment program contract differs from the replay workload")
        if deployment.get("mode") != "pipeline":
            raise ValueError("expected a generated pipeline deployment")
        if "in_place" in deployment and deployment["in_place"] is not True:
            raise ValueError("in-place forwarding must be explicitly enabled")
        if deployment.get("sdk_unused_lcore") != self._unused_lcore:
            raise ValueError("pipeline deployment differs from the bound SDK idle lcore value")

    def _expected_calls(self, deployment, count):
        replicas = deployment["replicas"]
        if not replay_allocation(deployment["mode"], replicas):
            raise ValueError("generated pipeline replay requires an admitted stage allocation")
        if "stage_keys" not in deployment:
            return mixed_radix_worker_calls(count, replicas)

        from compiler.nfchain.pipeline_runtime import pipeline_worker_calls

        keys = deployment["stage_keys"]
        if (type(keys) is not list or len(keys) != len(replicas) or not any(keys)
                or any(key is not None and (copies < 2 or key not in ("fid", "source", "port"))
                       for key, copies in zip(keys, replicas, strict=True))
                or count % len(self._cycle)):
            raise ValueError("generated keyed replay requires admitted routes and complete cycles")
        binding = (tuple(keys), tuple(replicas), count)
        if binding not in self._routes:
            self._routes[binding] = pipeline_worker_calls(self._cycle, replicas, keys,
                                                         repeats=count // len(self._cycle))
        return self._routes[binding]

    def audit(self, read, deployment, phases):
        self.validate_preload(deployment)
        elapsed = {}
        for mode, count in self.frames.items():
            def read_role(name):
                return read(f"{mode}/{name}")

            record = json.loads(read_role("replay.json"))
            stdout = read_role("dut.stdout").splitlines()
            summary = json.loads(stdout[-1])
            state = read_role("state.json")
            expected_inputs = {**self.inputs, "executable": deployment["binary_sha256"]}
            if (record["kind"] != "nfchain-pcap-replay-v1" or record["inputs_sha256"] != expected_inputs or
                    type(record["frames"]) is not int or record["frames"] != count
                    or record["capture"] is not (mode == "capture") or
                    record["cpus"] != deployment["cpus"] or record["state_sha256"] != sha256(state).hexdigest() or
                    not same_json(json.loads(read_role("exit.json")), {"dut": 0}) or
                    summary["mode"] != deployment["mode"] or summary["stage_counts"] != deployment["replicas"] or
                    not same_json(summary.get("table_capacity", 64), self.table_capacity) or
                    summary["status"] != "completed" or
                    any(summary[key] != count for key in ("received", "admitted", "tx_accepted"))):
                raise ValueError(f"{mode} replay differs from its frozen deployment or completion record")
            expected_state = dict(schema_version=1, kind="alkali-nfchain-final-state", tables=self.state[count])
            if not same_json(json.loads(state), expected_state):
                raise ValueError(f"{mode} replay final state differs from independent execution")
            if mode == "capture":
                returned = read_role("returned.pcap")
                if (sha256(returned).hexdigest() != record["capture_sha256"]
                        or list(pcap_frames(BytesIO(returned))) != self.capture):
                    raise ValueError("captured replay bytes differ from independent execution")
            duration, ack = record["elapsed_ns"], record["start_ack_ns"]
            if type(duration) is not int or type(ack) is not int or not 0 < ack < duration:
                raise ValueError(f"{mode} replay has invalid monotonic timing")
            phases[mode] = _audit_routed_records(read_role, mode, [*map(json.loads, stdout[:-1]), summary],
                                                record, deployment, count,
                                                expected_calls=self._expected_calls(deployment, count),
                                                unused_lcore=self._unused_lcore)
            elapsed[mode] = duration
        return elapsed


class StagedCardReplayRunner:
    """Audit the staged replay before acknowledging the tuning journal."""

    def __init__(self, workload, environment_id, evidence, site):
        self.workload = workload
        self.environment_id = environment_id
        self.evidence = Path(evidence).resolve()
        self.site = site

    def _deployment(self, request, raw):
        deployment = json.loads(raw)
        if sha256(raw).hexdigest() != request.artifact_sha256:
            raise ValueError("deployment differs from the issued SHA-256")
        if (deployment["kind"], deployment["candidate_id"], deployment["workload_id"],
                deployment["protocol_id"], deployment["environment_id"]) != (
                MANIFEST, request.candidate_id, self.workload.id, self.workload.protocol_id,
                self.environment_id):
            raise ValueError("deployment differs from the issued scope")
        if ((request.workload_id, request.protocol_id) != (self.workload.id, self.workload.protocol_id) or
                deployment["input_sha256"] != self.workload.inputs or deployment["frames"] != self.workload.frames):
            raise ValueError("issued request differs from prepared replay")
        self.workload.validate_preload(deployment)
        if "stage_keys" in deployment:
            self.workload._expected_calls(deployment, self.workload.frames["capture"])
        if not re.fullmatch("[a-f0-9]{32}", request.attempt_id):
            raise ValueError("expected a journal attempt ID")
        return deployment

    def _reserve(self, request):
        try:
            raw = file_path(request.artifact_uri).read_bytes()
            deployment = self._deployment(request, raw)
            output = self.evidence / request.attempt_id
            output.mkdir(mode=0o700, exist_ok=False)
            (output / "deployment.json").write_bytes(raw)
        except FileExistsError:
            # existing evidence may belong to a launched attempt that needs reconciliation
            raise
        except (OSError, KeyError, TypeError, ValueError) as error:
            raise BF3Unavailable(str(error)) from error
        return output, deployment

    def _audit(self, request, output, records, deployment, seconds, *, expected_elapsed=None, retain=True):
        common = dict(request=request, environment_id=self.environment_id, evidence_uri=output.as_uri(),
                      target_runs=len(self.workload.frames), target_seconds=seconds)
        phases = {}
        try:
            elapsed = self.workload.audit(records, deployment, phases)
            audited_seconds = sum(elapsed.values()) / 1e9
            if expected_elapsed is not None and not same_json(expected_elapsed, elapsed):
                raise ValueError("archive role intervals differ from the sealed terminal receipt")
            common["target_seconds"] = audited_seconds
            if (type(seconds) not in (float, int) or not 0 < seconds <= ROUTED_TIMEOUT_SECONDS * len(elapsed)
                    or not isclose(seconds, audited_seconds, rel_tol=1e-12, abs_tol=1e-9)):
                raise ValueError("launcher replay seconds differ from audited target timing")
        except (KeyError, ValueError, TypeError, IndexError) as error:
            if retain:
                write_json(output / "audit.json", dict(status="failed", reason=str(error)))
            return FailedTrial(**common, reason=str(error))
        timed_ns = median(elapsed[role] for role in self.workload.timed_roles)
        rate = self.workload.timed_frames * 1_000_000_000 / timed_ns
        report = dict(status="passed", elapsed_ns=elapsed, correct_completions_pps=rate)
        if phases:
            report["phases_ns"] = phases
        if retain:
            write_json(output / "audit.json", report)
        return TrialResult(**common, correct=True, throughput_pps=rate, loss_fraction=0.0, p99_latency_us=None)


    def _job(self, request, deployment):
        hashes = {**self.workload.inputs, "binary": deployment["binary_sha256"]}
        assets = deployment["assets"]
        if set(assets) != set(hashes) or any(assets[name]["sha256"] != sha for name, sha in hashes.items()):
            raise ValueError("staged assets differ from the issued deployment")
        return dict(attempt_id=request.attempt_id,
                    request_sha256=sha256(json.dumps(asdict(request), sort_keys=True).encode()).hexdigest(),
                    resource_profile=profiles.DEFAULT, assets=assets,
                    pcap_preload=self.workload.pcap_preload,
                    **{key: deployment[key] for key in ("frames", "mode", "replicas", "cpus")},
                    **({"in_place": deployment["in_place"]} if "in_place" in deployment else {}))

    def measure(self, request):
        output, deployment = self._reserve(request)
        try:
            job = self._job(request, deployment)
            self.site._request(job)
            if "local_binary" in deployment:
                self.site.stage_binary(deployment["local_binary"], job["assets"]["binary"], output)
        except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as error:
            raise BF3Unavailable(str(error)) from error
        roles = self.site.submit(job, output)
        return self._resolve(request, output, output, deployment, roles)

    @staticmethod
    def _archive(transport, terminal, *, retain=False):
        limit = MAX_ARCHIVE_BYTES
        with (transport / "remote.tar.gz").open("rb") as source:
            compressed = source.read(limit + 1)
            if len(compressed) > limit or sha256(compressed).hexdigest() != terminal["archive_sha256"]:
                raise ValueError("transport archive differs from the sealed replay")
            if retain:
                os.fsync(source.fileno())
        return compressed

    @staticmethod
    def _transport_directory(output, settlement):
        source = settlement.get("transport", ".")
        if not isinstance(source, str) or (source != "." and not re.fullmatch(r"recovered-[a-zA-Z0-9_]+", source)):
            raise ValueError("invalid retained witness location")
        transport = output / source
        if transport.resolve(strict=True) != transport:
            raise ValueError("retained witness location must be inside its attempt directory")
        return transport

    def _resolve(self, request, output, transport, deployment, roles, *, retain=True):
        raw = (output / "job.json").read_bytes()
        job = self._job(request, deployment)
        command, expected_roles = self.site._request(job)
        if raw != command[-1].encode() or roles != expected_roles:
            raise ValueError("retained target job differs from the issued trial")
        try:
            terminal, sealed = self.site.terminal(transport, raw, roles)
            if terminal["archive_sha256"] is not None:
                compressed = self._archive(transport, terminal, retain=retain)
        except (OSError, KeyError, TypeError, ValueError) as error:
            raise UnresolvedAttempt(request) from error
        elapsed = terminal["elapsed_ns"]
        seconds = sum(elapsed.values()) / 1e9
        if terminal["error"] and not terminal["children"]:
            result = dict(state="unlaunched", evidence=terminal["error"])
        else:
            try:
                if terminal["error"]:
                    raise ValueError(terminal["error"])
                records = read_archive(compressed, roles)
                outcome = self._audit(request, output, records.__getitem__, deployment, seconds,
                                      expected_elapsed=elapsed, retain=retain)
            except (ValueError, EOFError, tarfile.TarError) as error:
                outcome = FailedTrial(request=request, environment_id=self.environment_id, evidence_uri=output.as_uri(),
                                      target_runs=sum(c["started"] for c in terminal["children"]),
                                      target_seconds=seconds, reason=str(error))
                if retain:
                    write_json(output / "audit.json", dict(status="failed", reason=str(error), elapsed_ns=elapsed,
                        incomplete_roles=[c["role"] for c in terminal["children"] if c["started"] and c["role"] not in elapsed],
                        child_wall_ns={c["role"]:c["wall_ns"] for c in terminal["children"]}))
            result = dict(state="result" if isinstance(outcome, TrialResult) else "failed", outcome=asdict(outcome))
        settlement = dict(terminal_sha256=sha256(sealed).hexdigest(), **result)
        if retain:
            # publish settlement only after the exact witness has been retained
            prior = output / "terminal.json"
            if prior.exists() and prior.read_bytes() != sealed:
                raise ValueError("recovered terminal contradicts the retained receipt")
            with (transport / "remote.stderr").open("rb") as source:
                os.fsync(source.fileno())
            settlement["transport"] = "." if transport == output else transport.name
            with TemporaryDirectory(prefix=".settlement-", dir=output) as temporary:
                pending = Path(temporary)
                (pending / "terminal.json").write_bytes(sealed)
                write_json(pending / "settlement.json", settlement)
                for name in ("terminal.json", "settlement.json"):
                    with (pending / name).open("rb") as source:
                        os.fsync(source.fileno())
                    (pending / name).replace(output / name)
        else:
            saved = json.loads((output / "settlement.json").read_bytes())
            saved.pop("transport", None)
            if not same_json(saved, settlement) or (output / "terminal.json").read_bytes() != sealed:
                raise ValueError("retained witness differs from the settled replay")
        if result["state"] == "unlaunched":
            raise BF3Unavailable(result["evidence"])
        return outcome

    def readback(self, request):
        """Recompute a settled outcome from the exact local witness without contacting the target."""
        if not re.fullmatch(r"[a-f0-9]{32}", request.attempt_id):
            raise ValueError("expected a journal attempt ID")
        output = self.evidence / request.attempt_id
        deployment = self._deployment(request, (output / "deployment.json").read_bytes())
        settlement = json.loads((output / "settlement.json").read_bytes())
        transport = self._transport_directory(output, settlement)
        _, roles = self.site._request(self._job(request, deployment))
        return self._resolve(request, output, transport, deployment, roles, retain=False)

    def recover(self, session, request):
        """Repeat readback of one issued attempt without issuing another target run."""
        self._journal_attempt(session, request, {"issued"})
        output = self.evidence / request.attempt_id
        try:
            raw = (output / "deployment.json").read_bytes()
        except FileNotFoundError:
            session.confirm_unlaunched(request, "NFChain launch did not reach deployment staging")
            return None
        deployment = self._deployment(request, raw)
        try:
            job = self._job(request, deployment)
            _, roles = self.site._request(job)
            try:
                outcome = (self.readback(request) if (output / "settlement.json").is_file()
                           else self._resolve(request, output, output, deployment, roles))
            except UnresolvedAttempt:
                transport, roles = self.site.recover(job, output)
                outcome = self._resolve(request, output, transport, deployment, roles)
        except BF3Unavailable as error:
            session.confirm_unlaunched(request, str(error))
            return None
        session.record(outcome)
        return outcome

    @staticmethod
    def _journal_attempt(session, request, states):
        entries = [row for row in session.status()["attempts"] if row["request"] == asdict(request)]
        if len(entries) != 1 or entries[0]["state"] not in states:
            raise ValueError("journal has no matching replay in the requested state")
        return entries[0]

    def acknowledge(self, session, request):
        """Remove a settled archive from the target and retain the duplicate fence."""
        row = self._journal_attempt(session, request, {"result", "failed", "unlaunched"})
        output = self.evidence / request.attempt_id
        deployment = self._deployment(request, (output / "deployment.json").read_bytes())
        job = self._job(request, deployment)
        command, roles = self.site._request(job)
        raw = (output / "job.json").read_bytes()
        sealed = (output / "terminal.json").read_bytes()
        settlement = json.loads((output / "settlement.json").read_bytes())
        wanted = settlement.get("outcome", {"evidence": settlement.get("evidence")})
        if (raw != command[-1].encode() or sha256(sealed).hexdigest() != settlement["terminal_sha256"]
                or settlement["state"] != row["state"] or not same_json(wanted, row["outcome"])):
            raise ValueError("settled journal entry differs from replay receipt readback")
        transport = self._transport_directory(output, settlement)
        terminal, retained = self.site.terminal(transport, raw, roles)
        if retained != sealed:
            raise ValueError("cleanup requires the exact retained terminal receipt")
        if terminal["archive_sha256"] is not None:
            self._archive(transport, terminal)
        self.site.acknowledge(request.attempt_id, raw, sealed)
        (output / "target-cleanup").write_bytes(sealed)
