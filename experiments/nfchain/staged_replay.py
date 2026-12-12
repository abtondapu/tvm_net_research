"""Replay pinned, staged NFChain inputs through a caller-supplied SSH transport."""

import argparse
import base64
import gzip
import zlib
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory, mkdtemp
import time
from types import SimpleNamespace
import zipfile

from compiler.dpdk.contract import target
from compiler.nfchain.pcap import digest
from experiments.nfchain import card_replay


ROLES = ("capture", "timed-1", "timed-2", "timed-3")
RECORDS = {"dut.argv.json", "dut.stdout", "dut.stderr", "exit.json", "replay.json", "state.json"}
MODULES = (
    "compiler/__init__.py", "compiler/resource_profile.py", "compiler/dpdk/__init__.py",
    "compiler/dpdk/contract.py", "compiler/nfchain/__init__.py", "compiler/nfchain/pcap.py",
    "experiments/__init__.py", "experiments/nfchain/__init__.py",
    "experiments/nfchain/card_replay.py", "experiments/nfchain/staged_replay.py",
)
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_BINARY_BYTES = 16 * 1024 * 1024
BINARY_UPLOAD_SECONDS = 90
CHILD_GUARD = ("timeout", "-k", "2s", "10s")
TERMINAL = b"alkali-nfchain-terminal "
_SIGNALS = {signal.SIGTERM, signal.SIGHUP}
BOOTSTRAP = """import base64, hashlib, json, os, sys
bundle = base64.b64decode(sys.argv.pop(1), validate=True)
if len(sys.argv) == 3:
    pin = json.loads(sys.argv[2]).get('endpoint_sha256')
    if pin is not None and hashlib.sha256(bundle).hexdigest() != pin:
        raise ValueError('endpoint bundle differs from the issued replay')
fd = os.memfd_create('nfchain-replay')
with os.fdopen(os.dup(fd), 'wb') as handle:
    handle.write(bundle)
sys.path.insert(0, f'/proc/self/fd/{fd}')
from experiments.nfchain.staged_replay import main
main()
"""


def package():
    """Package the maintained endpoint in memory without installing source on the card."""
    root = Path(__file__).resolve().parents[2]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name in MODULES:
            path = root / name
            data = path.read_bytes() if path.exists() or path.name != "__init__.py" else b""
            entry = zipfile.ZipInfo(name)
            bundle.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def _pins(owned, assets):
    for name, record in assets.items():
        path = Path(record["path"])
        if (not path.is_absolute() or not path.is_relative_to(owned) or path.resolve(strict=True) != path
                or not path.is_file() or path.stat().st_uid != os.getuid()
                or not re.fullmatch("[0-9a-f]{64}", record["sha256"]) or digest(path) != record["sha256"]):
            raise ValueError(f"{name} differs from its pinned file inside the owned directory")
        yield name, path


def _private(path):
    if (not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir()
            or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077):
        raise ValueError("the replay directory must be owned and private")


def _stage_binary(owned, asset, hostname):
    _private(owned)
    path = Path(asset["path"])
    if (os.uname().nodename != hostname or path.parent != owned
            or not re.fullmatch(r"[0-9a-f]{32}\.elf", path.name)):
        raise ValueError("expected a build-specific ELF destination on the assigned target")
    raw = sys.stdin.buffer.read(MAX_BINARY_BYTES + 1)
    if len(raw) > MAX_BINARY_BYTES or sha256(raw).hexdigest() != asset["sha256"]:
        raise ValueError("uploaded ELF differs from the issued hash")
    with NamedTemporaryFile(dir=owned, prefix=".stage-") as candidate:
        candidate.write(raw)
        candidate.flush()
        target(Path(candidate.name))
        os.fchmod(candidate.fileno(), 0o700)
        os.fsync(candidate.fileno())
        try:
            os.link(candidate.name, path)
        except FileExistsError:
            # reuse an identical previous upload. Never replace a destination
            pass
        dict(_pins(owned, {"binary": asset}))
        if not os.access(path, os.X_OK):
            raise ValueError("staged ELF destination is not executable")
    sys.stdout.write(json.dumps(asset, sort_keys=True) + "\n")


def replay_roles(frames):
    roles = ROLES
    limit = card_replay.MAX_PCAP_PRELOAD
    if (frames.keys() != set(roles) or any(type(n) is not int or not 1 <= n <= 1_000_000 for n in frames.values())
            or len({frames[name] for name in roles[1:]}) != 1 or frames["capture"] > limit
            or frames["capture"] >= frames[roles[1]]):
        raise ValueError("expected one bounded capture and three equal timed cohorts")
    return roles


def _validate(job):
    frames = job["frames"]
    roles = replay_roles(frames)
    if not re.fullmatch("[0-9a-f]{32}", job["attempt_id"]):
        raise ValueError("expected a unique attempt ID")
    cpus = job["cpus"]
    if (not cpus or any(type(cpu) is not int for cpu in [*cpus, *job["approved_cpus"]])
            or min(cpus) < 0 or len(set(cpus)) != len(cpus) or not set(cpus) <= set(job["approved_cpus"])):
        raise ValueError("requested CPUs must fall inside the explicit site allocation")
    replicas = job["replicas"]
    if (not card_replay.replay_allocation(job["mode"], replicas, job["resource_profile"])
            or len(cpus) != 1 + sum(replicas)):
        raise ValueError("requested CPUs and replicas differ from the declared layout")
    if job.keys() - {"frames", "attempt_id", "cpus", "approved_cpus", "mode", "replicas",
                     "resource_profile", "assets", "pcap_preload", "in_place", "request_sha256",
                     "hostname", "endpoint_sha256"} or job["assets"].keys() != {"binary", "pcap", "tables"}:
        raise ValueError("unexpected replay deployment fields")
    count = job.get("pcap_preload", 0)
    limit = card_replay.MAX_PCAP_PRELOAD
    if (type(count) is not int or not 1 <= count <= limit
            or count != frames["capture"] or frames[roles[1]] % count):
        raise ValueError("invalid preload for a full-cycle capture and three timed roles")
    if "in_place" in job and (job["in_place"] is not True or job["mode"] != "pipeline" or not count):
        raise ValueError("in-place forwarding requires true in a preloaded pipeline job")
    if "request_sha256" in job and any(not re.fullmatch("[a-f0-9]{64}", job.get(name, ""))
                                       for name in ("request_sha256", "endpoint_sha256")):
        raise ValueError("expected issued request and endpoint digests")
    if "request_sha256" in job and not re.fullmatch("[a-zA-Z0-9.-]+", job.get("hostname", "")):
        raise ValueError("bound replay requires the approved target hostname")
    return roles


class ReplayCancelled(Exception):
    pass


def _cancel(signum, frame):
    # subprocess retries InterruptedError while waiting for its child
    raise ReplayCancelled(f"replay cancelled by signal {signum}")


class _ObservedTrial(card_replay.Trial):
    child_guard = CHILD_GUARD if sys.platform == "linux" else ()
    sent_start = False

    def send(self, role, command):
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        try:
            super().send(role, command)
            if command == "START":
                self.sent_start = True
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    def start(self, role):
        # defer cancellation during Popen without inheriting a blocked signal mask
        interrupted = []
        previous = {sig: signal.signal(sig, lambda caught, _: interrupted.append(caught)) for sig in _SIGNALS}
        self.started_ns = time.monotonic_ns()
        try:
            super().start(role)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        print(f"started {role} pid={self.children[role].pid}", file=sys.stderr, flush=True)
        if interrupted:
            _cancel(interrupted[0], None)

    def close(self):
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        try:
            super().close()
            self.wall_ns = time.monotonic_ns() - self.started_ns if self.children else 0
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        for role, child in self.children.items():
            print(f"reaped {role} pid={child.pid} exit={child.returncode}", file=sys.stderr, flush=True)


def _attempt_directory(owned, attempt_id):
    if not re.fullmatch("[0-9a-f]{32}", attempt_id):
        raise ValueError("expected a unique attempt ID")
    for path in (owned, owned / "replay-receipts"):
        _private(path)
    return owned / "replay-receipts" / attempt_id


def _write_receipt(path, value):
    raw = json.dumps(value, sort_keys=True, allow_nan=False).encode() + b"\n"
    with path.open("xb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    return raw


def _serve(owned, raw):
    job = json.loads(raw)
    roles = _validate(job)
    if "hostname" in job and os.uname().nodename != job["hostname"]:
        raise ValueError("replay reached a different target hostname")
    _private(owned)
    if not set(job["cpus"]) <= os.sched_getaffinity(0):
        raise ValueError("requested CPUs are outside current affinity")
    if shutil.which(CHILD_GUARD[0]) is None:
        raise ValueError("the replay endpoint requires GNU timeout")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, _cancel)
    signal.signal(signal.SIGHUP, _cancel)
    (owned / "replay-receipts").mkdir(mode=0o700, exist_ok=True)
    attempt = _attempt_directory(owned, job["attempt_id"])
    attempt.mkdir(mode=0o700)
    identity = dict(attempt_id=job["attempt_id"], job_sha256=sha256(raw.encode()).hexdigest(), guard=list(CHILD_GUARD))
    _write_receipt(attempt / "issued.json", identity)
    elapsed, trials = {}, {}
    archive_path = attempt / "result.tar.gz"
    archive_sha = None
    error = None
    try:
        assets = dict(_pins(owned, job["assets"]))
        with TemporaryDirectory(prefix=".replay-", dir=attempt) as directory:
            root = Path(directory)
            for role in roles:
                def observed(output, config):
                    trial = _ObservedTrial(output, config)
                    trials[role] = trial
                    return trial

                result = card_replay.run(SimpleNamespace(
                    **assets, binary_sha256=job["assets"]["binary"]["sha256"],
                    cpus=job["cpus"], mode=job["mode"], replicas=job["replicas"],
                    resource_profile=job["resource_profile"], output=root/role,
                    frames=job["frames"][role], timeout_seconds=8, capture=role == "capture",
                    pcap_preload=job.get("pcap_preload", 0), in_place=job.get("in_place", False)),
                    trial_factory=observed)
                elapsed[role] = result["elapsed_ns"]
            names = sorted(archive_names(roles))
            limit = MAX_ARCHIVE_BYTES
            if sum((root / name).stat().st_size for name in names) > limit - 1024 * 1024:
                raise ValueError("replay outputs exceed the archive limit")
            with archive_path.open("xb") as output:
                with tarfile.open(fileobj=output, mode="w:gz", compresslevel=1) as archive:
                    for name in names:
                        archive.add(root / name, arcname=name, recursive=False)
                output.flush()
                os.fsync(output.fileno())
            archive_sha = digest(archive_path)
    except (OSError, ValueError, subprocess.SubprocessError, ReplayCancelled) as exc:
        error = str(exc)
        archive_path.unlink(missing_ok=True)
        archive_sha = None
    elapsed.update((role, trial.elapsed_ns) for role, trial in trials.items() if trial.elapsed_ns is not None)
    children = [dict(role=role, guard_pid=child.pid, exit=child.returncode, start_sent=trial.sent_start,
                     started=trial.replay_started,
                     wall_ns=getattr(trial, "wall_ns", None))
                for role, trial in trials.items() for child in trial.children.values()]
    if any(child["exit"] is None or child["wall_ns"] is None for child in children):
        raise RuntimeError("child exit remains unresolved")
    pending = attempt / "terminal.pending"
    terminal = _write_receipt(pending, dict(identity, children=children, elapsed_ns=elapsed,
                                           archive_sha256=archive_sha, error=error))
    pending.rename(attempt / "terminal.json")
    sys.stderr.buffer.write(TERMINAL + terminal)
    sys.stderr.buffer.flush()
    if archive_sha is not None:
        with archive_path.open("rb") as archive:
            shutil.copyfileobj(archive, sys.stdout.buffer)


def _read_terminal(owned, attempt_id, operation, expected):
    attempt = _attempt_directory(owned, attempt_id)
    _private(attempt)
    terminal = attempt / "terminal.json"
    if terminal.resolve(strict=True) != terminal or not terminal.is_file() or terminal.stat().st_size > 8192:
        raise ValueError("expected an exact terminal receipt")
    raw = terminal.read_bytes()
    record = json.loads(raw)
    if record["attempt_id"] != attempt_id or record["job_sha256"] != expected:
        raise ValueError("receipt belongs to a different issued replay")
    if operation == "read":
        sys.stderr.buffer.write(TERMINAL + raw)
        if record["archive_sha256"] is not None:
            archive = attempt / "result.tar.gz"
            if (archive.resolve(strict=True) != archive or not archive.is_file()
                    or archive.stat().st_size > MAX_ARCHIVE_BYTES or digest(archive) != record["archive_sha256"]):
                raise ValueError("retained archive differs from the replay receipt")
            with archive.open("rb") as handle:
                shutil.copyfileobj(handle, sys.stdout.buffer)
        return
    if operation != sha256(raw).hexdigest():
        raise ValueError("acknowledgment differs from the exact terminal receipt")
    names = {"issued.json", "terminal.json"}
    archive = attempt / "result.tar.gz"
    ack = attempt / "acknowledged"
    present = {path.name for path in attempt.iterdir()}
    if not names <= present <= names | {archive.name, ack.name}:
        raise ValueError("unexpected files in acknowledged replay directory")
    if ack.exists():
        if ack.resolve(strict=True) != ack or ack.read_bytes() != b"":
            raise ValueError("invalid acknowledgment fence")
    else:
        with ack.open("xb"):
            pass
    archive.unlink(missing_ok=True)
    sys.stdout.buffer.write(raw)


class _BoundedReader:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = MAX_ARCHIVE_BYTES

    def read(self, size):
        data = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("decompressed replay archive exceeds the byte limit")
        return data


def archive_names(roles):
    if tuple(roles) != ROLES:
        raise ValueError("invalid replay archive roles")
    return {f"{role}/{name}" for role in roles
            for name in RECORDS | ({"returned.pcap"} if role == "capture" else set())}


def _read_records(source, roles):
    wanted = archive_names(roles)
    remaining = MAX_ARCHIVE_BYTES
    with gzip.GzipFile(fileobj=source, mode="rb") as stream:
        bounded = _BoundedReader(stream)
        with tarfile.open(fileobj=bounded, mode="r|") as records:
            for entry in records:
                filename = entry.name
                if (filename not in wanted or not entry.isfile() or entry.issparse() or entry.size < 0 or
                        (entry.size <= 0 and not filename.endswith("/dut.stderr")) or entry.size > remaining):
                    raise ValueError(f"invalid replay archive entry {filename!r}")
                wanted.remove(filename)
                remaining -= entry.size
                yield filename, records.extractfile(entry).read()
        # tar stops at its end marker. Read through the gzip checksum as well
        while bounded.read(64 * 1024):
            pass
    if wanted:
        raise ValueError("incomplete replay archive")


def read_archive(compressed, roles):
    """Validate a buffered transport archive and return its exact named records."""
    limit = MAX_ARCHIVE_BYTES
    if len(compressed) > limit:
        raise ValueError("invalid or oversized replay archive")
    try:
        return dict(_read_records(io.BytesIO(compressed), roles))
    except (gzip.BadGzipFile, zlib.error) as error:
        raise ValueError("replay archive is not valid gzip") from error


class StagedReplay:
    """The site transport runs remote argv with a bounded timeout and separate output streams."""

    def __init__(self, transport, owned, approved_cpus, *, hostname=None):
        self.transport = transport
        self.owned = PurePosixPath(owned)
        if not self.owned.is_absolute() or ".." in self.owned.parts or len(self.owned.parts) < 3:
            raise ValueError("expected an absolute owned run directory")
        self.approved_cpus = list(approved_cpus)
        self.hostname = hostname
        self.bundle = package()

    def _request(self, deployment):
        job = {**deployment, "approved_cpus": self.approved_cpus}
        if self.hostname is not None:
            job["hostname"] = self.hostname
        if "request_sha256" in job:
            job["endpoint_sha256"] = sha256(self.bundle).hexdigest()
        roles = _validate(job)
        if any(not PurePosixPath(record["path"]).is_relative_to(self.owned) or
               ".." in PurePosixPath(record["path"]).parts for record in job["assets"].values()):
            raise ValueError("asset must be in the owned directory")
        return ["timeout", "-k", "5s", "48s", *self._endpoint(), json.dumps(job, sort_keys=True)], roles

    def _endpoint(self):
        return ["python3", "-S", "-c", BOOTSTRAP, base64.b64encode(self.bundle).decode(), str(self.owned)]

    def submit(self, deployment, output):
        command, roles = self._request(deployment)
        with (output / "job.json").open("x") as job:
            job.write(command[-1])
            job.flush()
            os.fsync(job.fileno())
        self._transfer(command, output)
        return roles

    def stage_binary(self, path, asset, output):
        with Path(path).open("rb") as binary:
            raw = binary.read(MAX_BINARY_BYTES + 1)
        if len(raw) > MAX_BINARY_BYTES or sha256(raw).hexdigest() != asset["sha256"]:
            raise ValueError("local ELF differs from the issued build")
        command = ["timeout", "-k", "2s", f"{BINARY_UPLOAD_SECONDS}s", *self._endpoint(), "--stage-binary",
                   json.dumps(asset, sort_keys=True), self.hostname]
        started = time.monotonic_ns()
        error = None
        try:
            with (output / "staging.stdout").open("xb") as stdout, (output / "staging.stderr").open("xb") as stderr:
                self.transport(command, input=raw, stdout=stdout, stderr=stderr, timeout=BINARY_UPLOAD_SECONDS + 7)
            if json.loads((output / "staging.stdout").read_bytes()) != asset:
                raise ValueError("target did not verify the issued ELF upload")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            error = type(exc).__name__
            raise
        finally:
            _write_receipt(output / "staging.json", dict(asset=asset, wall_ns=time.monotonic_ns() - started, error=error))

    def _transfer(self, command, output):
        started = time.monotonic_ns()
        error = None
        try:
            with (output / "remote.tar.gz").open("xb") as stdout, (output / "remote.stderr").open("xb") as stderr:
                self.transport(command, stdout=stdout, stderr=stderr, timeout=57)
        except (OSError, subprocess.SubprocessError) as exc:
            error = type(exc).__name__
            raise
        finally:
            _write_receipt(output / "transport.json", dict(wall_ns=time.monotonic_ns() - started, error=error))

    def recover(self, deployment, output):
        """Retrieve the existing sealed attempt. This endpoint never launches a DUT."""
        command, roles = self._request(deployment)
        raw = command[-1].encode()
        if (output / "job.json").read_bytes() != raw:
            raise ValueError("retained job differs from the issued replay")
        recovery = Path(mkdtemp(prefix="recovered-", dir=output))
        read = [*self._endpoint(), "--receipt", deployment["attempt_id"], "read", sha256(raw).hexdigest()]
        self._transfer(read, recovery)
        return recovery, roles

    @staticmethod
    def terminal(output, raw, roles):
        lines = [line for line in (output / "remote.stderr").read_bytes().splitlines() if line.startswith(TERMINAL)]
        if len(lines) != 1 or len(lines[0]) > 8192:
            raise ValueError("missing unique terminal receipt for issued replay")
        sealed = lines[0][len(TERMINAL):] + b"\n"
        value = json.loads(sealed)
        if (value["job_sha256"] != sha256(raw).hexdigest() or value["attempt_id"] != json.loads(raw)["attempt_id"]
                or value["guard"] != list(CHILD_GUARD)):
            raise ValueError("terminal receipt differs from issued replay")
        children, elapsed = value["children"], value["elapsed_ns"]
        if ([c["role"] for c in children] != list(roles[:len(children)])
                or len({c["guard_pid"] for c in children}) != len(children)
                or any(type(c["guard_pid"]) is not int or c["guard_pid"] <= 0 or type(c["exit"]) is not int
                       or type(c["started"]) is not bool or type(c["start_sent"]) is not bool
                       or (c["started"] and not c["start_sent"])
                       or type(c["wall_ns"]) is not int or c["wall_ns"] <= 0 for c in children)
                or set(elapsed) != {c["role"] for c in children[:len(elapsed)]}
                or any(type(elapsed[c["role"]]) is not int or not 0 < elapsed[c["role"]] <= c["wall_ns"]
                       or not c["started"] for c in children if c["role"] in elapsed)):
            raise ValueError("terminal receipt contains inconsistent child exits or intervals")
        if any(c["start_sent"] != c["started"] for c in children):
            raise ValueError("target START delivery is unresolved")
        if value["error"] is None:
            if (len(elapsed) != len(roles) or any(c["exit"] for c in children)
                    or not re.fullmatch("[0-9a-f]{64}", value["archive_sha256"] or "")):
                raise ValueError("completed replay requires a sealed archive and every child result")
        elif type(value["error"]) is not str or not value["error"] or value["archive_sha256"] is not None:
            raise ValueError("invalid failed terminal receipt")
        return value, sealed

    def acknowledge(self, attempt_id, raw, sealed):
        """Acknowledge one exact receipt after the host has settled it."""
        with TemporaryDirectory() as directory:
            target = Path(directory)
            with (target / "reply").open("wb") as stdout, (target / "stderr").open("wb") as stderr:
                self.transport([*self._endpoint(), "--receipt", attempt_id, sha256(sealed).hexdigest(),
                                sha256(raw).hexdigest()], stdout=stdout, stderr=stderr, timeout=20)
            if (target / "reply").read_bytes() != sealed:
                raise ValueError("target did not acknowledge the exact settled replay")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owned", type=Path)
    parser.add_argument("job", nargs="?")
    parser.add_argument("--receipt", nargs=3, metavar=("ATTEMPT", "OPERATION", "JOB_SHA256"))
    parser.add_argument("--stage-binary", nargs=2, metavar=("ASSET", "HOSTNAME"))
    args = parser.parse_args()
    try:
        if sum(value is not None for value in (args.job, args.receipt, args.stage_binary)) != 1:
            parser.error("specify one replay job, receipt operation or ELF upload")
        if args.receipt:
            _read_terminal(args.owned, *args.receipt)
        elif args.stage_binary:
            _stage_binary(args.owned, json.loads(args.stage_binary[0]), args.stage_binary[1])
        else:
            _serve(args.owned, args.job)
    except (OSError, ValueError, KeyError, TypeError, ReplayCancelled) as error:
        parser.exit(2, f"Staged replay failed with {error}\n")


if __name__ == "__main__":
    main()
