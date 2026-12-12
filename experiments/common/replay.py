"""Stage a bounded software replay and settle its guarded target receipt."""

from dataclasses import asdict
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import tarfile
from tempfile import NamedTemporaryFile
import time
from urllib.parse import unquote, urlparse


CONSOLE = ("dut.stdout", "dut.stderr", "exit")
ARCHIVE_LIMIT = 24 * 1024 * 1024
ASSET_LIMIT = 16 * 1024 * 1024
TERMINAL = "alkali-receive-terminal "

# this command stages only the verified binary and inputs. A guard bounds the
# application even if the SSH connection disappears while it is running
ENDPOINT = r'''
import hashlib, io, json, os, shutil, signal, subprocess, sys, tarfile, time
from pathlib import Path

raw = sys.argv[1].encode()
job = json.loads(raw)
receipt = dict(job_sha256=hashlib.sha256(raw).hexdigest(), guard_pid=None, dut_pid=None,
               exit=None, target_wall_ns=None, archive_sha256=None, error=None)
base = Path(job["directory"])
if (os.uname().machine != "aarch64" or os.uname().nodename != job["hostname"]
        or not base.is_absolute() or base.resolve(strict=True) != base
        or not base.is_dir() or base.stat().st_uid != os.getuid()
        or not set(job["cpus"]) <= os.sched_getaffinity(0)):
    raise ValueError("invalid target architecture, personal directory or CPU allocation")
os.umask(0o077)
# complete the bounded cleanup if the transport drops the command session
for sig in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, lambda *_: None)
reserved = base / ("receive-" + job["attempt_id"])
reserved.mkdir(mode=0o700)
root = reserved / "run"
root.mkdir(mode=0o700)
archive = None
try:
    for name, asset in sorted(job["assets"].items()):
        data = sys.stdin.buffer.read(asset["size"])
        if len(data) != asset["size"] or hashlib.sha256(data).hexdigest() != asset["sha256"]:
            raise ValueError("staged bytes differ from " + name)
        (root / name).write_bytes(data)
    if sys.stdin.buffer.read(1):
        raise ValueError("unexpected staging data")
    (root / "forward.elf").chmod(0o700)
    runtime = root / "runtime"
    runtime.mkdir(mode=0o700)
    env = dict(os.environ, XDG_RUNTIME_DIR=str(runtime))
    with (root / "dut.stdout").open("wb") as out, (root / "dut.stderr").open("wb") as err:
        started = time.monotonic_ns()
        with subprocess.Popen(job["argv"], cwd=root, env=env, stdout=out, stderr=err,
                              stdin=subprocess.DEVNULL, start_new_session=True) as process:
            receipt["guard_pid"] = process.pid
            receipt["exit"] = process.wait()
        receipt["target_wall_ns"] = time.monotonic_ns() - started
    if (root / "dut.pid").is_file():
        receipt["dut_pid"] = int((root / "dut.pid").read_text())
    if not 0 <= receipt["exit"] <= 127:
        raise RuntimeError("unexpected guard exit; reconcile the owned attempt")
    (root / "exit").write_text(str(receipt["exit"]) + "\n")
    names = job["output_files"]
    paths = [root / name for name in names if (root / name).is_file()]
    if sum(path.stat().st_size for path in paths) > 20 * 1024 * 1024:
        raise ValueError("capture exceeded declared output allowance")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as output:
        for path in paths:
            output.add(path, arcname=path.name, recursive=False)
    archive = buffer.getvalue()
    if len(archive) > job["archive_limit"]:
        raise ValueError("capture archive exceeded its declared limit")
    with (reserved / "response.tar.gz").open("xb") as saved:
        saved.write(archive)
        saved.flush()
        os.fsync(saved.fileno())
    receipt["archive_sha256"] = hashlib.sha256(archive).hexdigest()
except (OSError, ValueError, tarfile.TarError) as error:
    archive = None
    (reserved / "response.tar.gz").unlink(missing_ok=True)
    receipt["error"] = str(error)
if receipt["guard_pid"] is not None and receipt["exit"] is None:
    raise RuntimeError("guard termination could not be established")
shutil.rmtree(root)
terminal = "alkali-receive-terminal " + json.dumps(receipt) + "\n"
with (reserved / "terminal.pending").open("x") as saved:
    saved.write(terminal)
    saved.flush()
    os.fsync(saved.fileno())
(reserved / "terminal.pending").rename(reserved / "terminal")
print(terminal, end="", file=sys.stderr, flush=True)
if archive is not None:
    sys.stdout.buffer.write(archive)
'''

RECONCILE = r'''
import hashlib, os, re, sys
from pathlib import Path
folder, operation, hostname, archive_limit = Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
if (os.uname().machine != "aarch64" or os.uname().nodename != hostname
        or not folder.is_absolute() or folder.parent.resolve(strict=True) != folder.parent
        or folder.parent.stat().st_uid != os.getuid() or folder.is_symlink()
        or not re.fullmatch(r"receive-[0-9a-f]{32}", folder.name)
        or (operation != "read" and not re.fullmatch(r"[0-9a-f]{64}", operation))):
    raise ValueError("expected the owned receive reservation")
if not folder.exists():
    if operation == "read":
        raise FileNotFoundError("no terminal receive record")
    sys.stdout.buffer.write(b"absent\n")
    sys.exit(0)
if folder.resolve(strict=True) != folder or not folder.is_dir() or folder.stat().st_uid != os.getuid():
    raise ValueError("expected the owned receive reservation")
terminal = folder / "terminal"
if operation != "read" and not any(folder.iterdir()):
    folder.rmdir()
    sys.stdout.buffer.write(b"absent\n")
    sys.exit(0)
if terminal.resolve(strict=True) != terminal or not terminal.is_file() or terminal.stat().st_size > 8192:
    raise ValueError("invalid receive terminal record")
data = terminal.read_bytes()
archive = folder / "response.tar.gz"
if archive.is_symlink() or (archive.exists() and
        (not archive.is_file() or archive.stat().st_size > archive_limit)):
    raise ValueError("invalid stored receive archive")
if {p.name for p in folder.iterdir()} - {"terminal", "response.tar.gz"}:
    raise ValueError("receive reservation still has live files")
if operation == "read":
    sys.stdout.buffer.write(data)
    if archive.is_file():
        sys.stdout.buffer.write(archive.read_bytes())
else:
    if hashlib.sha256(data).hexdigest() != operation:
        raise ValueError("expected the same completed receipt")
    archive.unlink(missing_ok=True)
    terminal.unlink()
    folder.rmdir()
    sys.stdout.buffer.write(data)
'''

def digest(data):
    return sha256(data).hexdigest()


def _save_receipt(path, raw):
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("local receipt differs from the exact terminal record")
        return
    with NamedTemporaryFile(dir=path.parent) as pending:
        pending.write(raw)
        pending.flush()
        os.fsync(pending.fileno())
        try:
            os.link(pending.name, path)
        except FileExistsError:
            if path.read_bytes() != raw:
                raise ValueError("local receipt differs from the exact terminal record")



def publish_json(path, value, *, deferred=False):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    if not deferred:
        _save_receipt(path, raw)
    return dict(uri=path.as_uri(), sha256=digest(raw))


def file_path(uri):
    if uri.startswith("file:"):
        value = urlparse(uri)
        if value.scheme != "file" or value.netloc or value.query or value.fragment:
            raise ValueError("expected a local file URI for the deployment")
        return Path(unquote(value.path))
    return Path(uri)


def unpack(archive, files=CONSOLE):
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as compressed:
            plain = compressed.read(ARCHIVE_LIMIT + 1)
    except gzip.BadGzipFile as error:
        raise ValueError("receive archive is not valid gzip") from error
    if len(plain) > ARCHIVE_LIMIT:
        raise ValueError("receive archive exceeds its maximum size")
    with tarfile.open(fileobj=io.BytesIO(plain)) as inputs:
        entries = inputs.getmembers()
        if (len(entries) != len(files) or {entry.name for entry in entries} != set(files)
                or any(not entry.isfile() or entry.issparse() or entry.size < 0 for entry in entries)
                or sum(entry.size for entry in entries) > ARCHIVE_LIMIT):
            raise ValueError("receive archive differs from its required output inventory")
        return {entry.name: inputs.extractfile(entry).read() for entry in entries}


class ConfinedReplay:
    """Stage an issued software replay and retain the guarded launch receipt."""

    output_files = CONSOLE
    archive_limit = ARCHIVE_LIMIT

    def __init__(self, environment_id, evidence, *, ssh, hostname, directory, cpus, env=None):
        if not isinstance(ssh, (list, tuple)) or not ssh or any(not isinstance(arg, str) or not arg for arg in ssh):
            raise ValueError("declare the approved SSH argument array")
        self.environment_id = environment_id
        self.evidence = Path(evidence).resolve(strict=True)
        self.ssh = tuple(ssh)
        self.hostname = hostname
        self.directory = str(PurePosixPath(directory))
        self.cpus = frozenset(cpus)
        self.env = env
        if (not self.environment_id or not self.hostname or not self.directory.startswith("/")
                or self.directory == "/" or ".." in PurePosixPath(self.directory).parts or not self.cpus
                or any(type(cpu) is not int or cpu < 0 for cpu in self.cpus)):
            raise ValueError("declare the site transport, personal directory, environment and assigned CPUs")

    def _location(self, request):
        if not re.fullmatch("[a-f0-9]{32}", request.attempt_id):
            raise ValueError("expected a unique issued trial ID")
        return self.evidence / request.attempt_id

    def launch_attempted(self, request):
        return (self._location(request) / "transport.stderr").exists()

    def read_settled(self, request, expected):
        outcome = self.readback(request)
        location = self._location(request)
        if (asdict(outcome) != expected
                or (location / "target-cleanup").read_bytes() != self._receipt(location)[1]):
            raise ValueError("receive witness differs from the settled outcome or cleanup receipt")
        return outcome

    def _bound_job(self, job):
        return dict(job, endpoint_sha256=digest(ENDPOINT.encode()),
                    output_files=list(self.output_files), archive_limit=self.archive_limit)

    def _launch(self, location, job, payload, deployment_raw):
        location.mkdir(mode=0o700)
        (location / "deployment.json").write_bytes(deployment_raw)
        job_raw = json.dumps(self._bound_job(job), sort_keys=True).encode()
        (location / "job.json").write_bytes(job_raw)
        command = shlex.join(["timeout", "-k", "18s", "25s", "python3", "-c", ENDPOINT, job_raw.decode()])
        started = time.monotonic_ns()
        with (location / "raw.tar.gz").open("wb") as out, (location / "transport.stderr").open("wb") as err:
            result = subprocess.run([*self.ssh, command], input=payload, stdout=out, stderr=err,
                                    env=self.env, timeout=45)
        publish_json(location / "transport.json", dict(exit=result.returncode, wall_ns=time.monotonic_ns() - started))

    def _receipt(self, location):
        job_raw = (location / "job.json").read_bytes()
        recovered = location / "recovered.stderr"
        source = recovered if recovered.exists() else location / "transport.stderr"
        lines = [line for line in source.read_text(errors="replace").splitlines() if line.startswith(TERMINAL)]
        if len(lines) != 1:
            raise RuntimeError("cannot identify a unique terminal receive receipt. Reconcile the issued trial")
        receipt = json.loads(lines[0][len(TERMINAL):])
        if receipt["job_sha256"] != digest(job_raw):
            raise RuntimeError("cannot find the matching terminal receive receipt. Reconcile the issued trial")
        return receipt, (lines[0] + "\n").encode()

    def _receipt_command(self, request, operation):
        self._location(request)
        location = str(PurePosixPath(self.directory) / ("receive-" + request.attempt_id))
        command = shlex.join(["python3", "-c", RECONCILE, location, operation, self.hostname, str(self.archive_limit)])
        return subprocess.check_output([*self.ssh, command], env=self.env, timeout=20)

    def archive_path(self, location):
        recovered = location / "recovered.tar.gz"
        return recovered if recovered.exists() else location / "raw.tar.gz"

    def ensure_response(self, request):
        location = self._location(request)
        try:
            receipt, _ = self._receipt(location)
        except (OSError, ValueError, RuntimeError):
            pass
        else:
            archive = self.archive_path(location)
            if receipt["archive_sha256"] is None:
                return receipt
            if (archive.is_file() and archive.stat().st_size <= self.archive_limit
                    and digest(archive.read_bytes()) == receipt["archive_sha256"]):
                return receipt

        reply = self._receipt_command(request, "read")
        terminal, separator, archive = reply.partition(b"\n")
        prefix = TERMINAL.encode()
        if not separator or not terminal.startswith(prefix):
            raise RuntimeError("no terminal record for the issued job")
        receipt = json.loads(terminal[len(prefix):])
        if receipt["job_sha256"] != digest((location / "job.json").read_bytes()):
            raise ValueError("target receipt differs from the issued job")
        expected = receipt["archive_sha256"]
        if len(archive) > self.archive_limit or (digest(archive) if archive else None) != expected:
            raise ValueError("recovered archive differs from the target receipt")
        _save_receipt(location / "recovered.stderr", terminal + separator)
        if expected is not None:
            _save_receipt(location / "recovered.tar.gz", archive)
        return receipt

    def acknowledge(self, request):
        """Remove only the exact completed target receipt after journal settlement."""
        location = self._location(request)
        _, raw = self._receipt(location)
        marker = location / "target-cleanup"
        if marker.exists():
            _save_receipt(marker, raw)
            return
        _save_receipt(location / "cleanup-request", raw)
        if self._receipt_command(request, digest(raw)) not in (raw, b"absent\n"):
            raise RuntimeError("target did not acknowledge cleanup of the exact receive receipt")
        _save_receipt(marker, raw)
