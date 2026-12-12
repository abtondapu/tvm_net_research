"""Measure a finite NFChain run using only an in-memory DPDK pcap port."""

import json
import os
import selectors
import signal
import subprocess
import time

from compiler import resource_profile as profiles
from compiler.dpdk.contract import eal_arguments
from compiler.nfchain.pcap import MAX_PCAP_PRELOAD, digest


IN_PLACE_MARKER = "alkali-dpdk-in-place"


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


class Trial:
    child_guard = ()
    elapsed_ns = None
    replay_started = False

    def __init__(self, output, config):
        self.output, self.config = output, config
        self.end = time.monotonic() + config["timeout_seconds"]
        self.children = {}
        self.captured = set()

    def remaining(self):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("NFChain trial deadline elapsed")
        return remaining

    def start(self, role):
        argv = self.config[role]
        write_json(self.output / (role + ".argv.json"), argv)
        with (self.output / (role + ".stderr")).open("xb") as error:
            self.children[role] = subprocess.Popen([*self.child_guard, *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=error, bufsize=0, start_new_session=True,
                env={**os.environ, "RUNTIME_DIRECTORY": str(self.output / "runtime")})

    def capture(self, role, raw):
        with (self.output / (role + ".stdout")).open("ab") as output:
            output.write(raw)

    def line(self, role):
        process = self.children[role]
        raw = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while not raw.endswith(b"\n"):
                if not selector.select(self.remaining()):
                    raise TimeoutError(f"{role} did not send a control record")
                byte = process.stdout.read(1)
                if not byte or len(raw) >= 65536:
                    raise ValueError(f"{role} did not send a complete bounded control record")
                raw.extend(byte)
        self.capture(role, raw)
        return json.loads(raw)

    def send(self, role, command):
        data = command.encode() + b"\n"
        if self.children[role].stdin.write(data) != len(data):
            raise OSError(f"short {role} control write")

    def finish(self, role):
        process = self.children[role]
        raw, _ = process.communicate(timeout=self.remaining())
        self.capture(role, raw)
        self.captured.add(role)
        if process.returncode != 0:
            raise ValueError(f"{role} exited with status {process.returncode}. See {role}.stderr")
        return raw

    def close(self):
        errors = []
        for role, process in self.children.items():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError as error:
                    errors.append(f"{role} signal: {error}")
        for role, process in self.children.items():
            if role in self.captured:
                continue
            try:
                raw, _ = process.communicate(timeout=3)
                self.capture(role, raw)
            except subprocess.TimeoutExpired as error:
                self.capture(role, error.output or b"")
                errors.append(f"{role} did not close its output after termination")
        write_json(self.output / "exit.json", {role: process.returncode for role, process in self.children.items()})
        if errors:
            raise ValueError("; ".join(errors))


def replay_allocation(mode, replicas, profile=profiles.DEFAULT):
    if mode != "pipeline" or any(type(count) is not int or count <= 0 for count in replicas):
        return False
    limits = profiles.get(profile)
    return 1 <= len(replicas) <= limits.stages and sum(replicas) <= limits.workers


def vdev_path(path):
    if any(char in str(path) for char in ",=[]\r\n\"'"):
        raise ValueError("pcap paths must be literal values in the DPDK device arguments")
    return str(path)


def progress(event, name, requested, completed):
    if (event.get("event") != name or event.get("requested_rx") != requested or
            any(event.get(key) != completed for key in ("received", "admitted", "tx_accepted")) or
            event.get("pending_input") is not False or event.get("outstanding") != 0):
        raise ValueError(f"incomplete or unexpected {name} record")


def check_in_place(stderr, count, *, in_place):
    """Require the exact raw forwarding counter for the requested buffer mode."""
    records = []
    for line in stderr.splitlines():
        if not line.lstrip().startswith("{") or (not in_place and f'"{IN_PLACE_MARKER}"' not in line):
            continue
        try:
            fields = json.loads(line, object_pairs_hook=list)
        except json.JSONDecodeError as error:
            if f'"{IN_PLACE_MARKER}"' in line:
                raise ValueError("malformed in-place forwarding counter") from error
            continue
        if ("kind", IN_PLACE_MARKER) in fields:
            records.append(sorted(fields, key=lambda field: field[0]))
    expected = [[("admitted", count), ("kind", IN_PLACE_MARKER), ("schema_version", 1)]] if in_place else []
    if json.dumps(records) != json.dumps(expected):
        raise ValueError("in-place forwarding count differs from the declared replay")


def replay_arguments(binary, pcap, tables, output, *, cpus, replicas, mode, frames, timeout_seconds, capture,
                     pcap_preload=0, in_place=False):
    if mode != "pipeline":
        raise ValueError("replay requires a generated pipeline")
    if type(pcap_preload) is not int or not 0 <= pcap_preload <= MAX_PCAP_PRELOAD:
        raise ValueError(f"PCAP preload requires between zero and {MAX_PCAP_PRELOAD} frames")
    if type(in_place) is not bool or (in_place and (mode != "pipeline" or not pcap_preload
            or frames % pcap_preload or (frames != pcap_preload if capture else frames <= pcap_preload))):
        raise ValueError("in-place forwarding requires a preloaded pipeline replay of complete cycles")
    device = "net_pcap0,rx_pcap=" + vdev_path(pcap) + ",infinite_rx=1"
    if capture:
        device += ",tx_pcap=" + vdev_path(output / "returned.pcap")
    preload = ["--pcap-preload", str(pcap_preload)] if pcap_preload else []
    buffer_mode = ["--in-place"] if in_place else []
    return [str(binary), *eal_arguments(cpus), "--vdev", device, "--", "--port", "0", "--replicas", ",".join(map(str, replicas)),
            "--rx-count", str(frames), "--control-stdin", "--tables", str(tables), *preload, *buffer_mode,
            "--state-output", str(output / "state.json"), "--timeout-ms", str(timeout_seconds * 1000)]


def run(args, *, trial_factory=Trial):
    cpus, replicas = args.cpus, args.replicas
    if (not replay_allocation(args.mode, replicas, args.resource_profile) or
            len(cpus) != 1 + sum(replicas) or len(set(cpus)) != len(cpus) or min(cpus) < 0):
        raise ValueError("require an admitted allocation and distinct controller and worker CPUs")
    if args.frames < 1 or not 1 <= args.timeout_seconds <= 60:
        raise ValueError("require a positive frame count and a deadline from 1 to 60 seconds")
    binary, pcap, tables = (p.resolve(strict=True) for p in (args.binary, args.pcap, args.tables))
    if digest(binary) != args.binary_sha256:
        raise ValueError("executable differs from its pinned hash")
    output = args.output.resolve()
    pcap_preload = getattr(args, "pcap_preload", 0)
    in_place = getattr(args, "in_place", False)
    argv = replay_arguments(binary, pcap, tables, output, cpus=cpus, replicas=replicas, mode=args.mode,
                            frames=args.frames, timeout_seconds=args.timeout_seconds, capture=args.capture,
                            pcap_preload=pcap_preload, in_place=in_place)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    (output / "runtime").mkdir(mode=0o700)
    inputs = {"executable": digest(binary), "pcap": digest(pcap), "tables": digest(tables)}
    trial = trial_factory(output, {"timeout_seconds": args.timeout_seconds, "dut": argv})
    try:
        begin = time.monotonic_ns()
        trial.start("dut")
        progress(trial.line("dut"), "ready", args.frames, 0)
        start = time.monotonic_ns()
        trial.send("dut", "START")
        started = trial.line("dut")
        ack = time.monotonic_ns()
        progress(started, "started", args.frames, 0)
        trial.replay_started = True
        complete = trial.line("dut")
        end = time.monotonic_ns()
        progress(complete, "cohort-ready", args.frames, args.frames)
        trial.elapsed_ns = end - start
        trial.send("dut", "STOP")
        summary = json.loads(trial.finish("dut").splitlines()[-1])
        exit_time = time.monotonic_ns()
    finally:
        trial.close()
    observed_cpus = [summary["controller"]["cpu"], *[worker["cpu"] for worker in summary["workers"]]]
    if (summary.get("status") != "completed" or summary.get("reason") != "coordinated-cohort-stopped" or
            summary.get("mode") != args.mode or summary.get("stage_counts") != replicas or observed_cpus != cpus or
            summary.get("pcap_preload", 0) != pcap_preload or
            any(summary.get(key) != args.frames for key in ("received", "admitted", "tx_accepted")) or
            any(summary.get(key) != 0 for key in ("rejected", "pending_cancelled", "admitted_cancelled")) or
            summary.get("pmd_stats") != dict(ipackets=args.frames, opackets=args.frames, imissed=0,
                                             ierrors=0, oerrors=0, rx_nombuf=0)):
        raise ValueError("replay did not complete at the declared allocation")
    if in_place:
        check_in_place((output / "dut.stderr").read_text(), args.frames, in_place=True)
    result = dict(kind="nfchain-pcap-replay-v1", frames=args.frames, cpus=cpus,
                  scope="In-memory software PMD and application. Clock from START write to cohort-ready read.",
                  elapsed_ns=end - start, start_ack_ns=ack - start,
                  startup_ns=start - begin, teardown_ns=exit_time - end,
                  capture=args.capture, inputs_sha256=inputs, state_sha256=digest(output / "state.json"))
    if args.capture:
        result["capture_sha256"] = digest(output / "returned.pcap")
    else:
        result["observed_completions_pps"] = args.frames * 1_000_000_000 / result["elapsed_ns"]
    write_json(output / "replay.json", result)
    return result
