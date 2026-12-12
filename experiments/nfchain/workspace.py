"""Stage one NFChain study's immutable inputs and close its verified replay directory."""

from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from uuid import uuid4


INPUTS = {"offered.pcap": 32 * 1024 * 1024, "tables.bin": 16 * 1024 * 1024}
ELF_LIMIT = 16 * 1024 * 1024
RECEIPT_LIMIT = 8192
CONTROL_LIMIT = 256 * 1024
EMPTY_SHA256 = sha256(b"").hexdigest()


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def _sha(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)


def _exists(path):
    return os.path.lexists(path)


def _directory(path, *, private=True):
    info = path.lstat()
    permissions = 0o077 if private else 0o022
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & permissions):
        raise ValueError("expected an owned canonical directory")


@contextmanager
def _target_lock(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _directory(path)
        if not os.path.samestat(path.lstat(), os.fstat(fd)):
            raise ValueError("workspace moved before the operation acquired its lock")
        yield
    finally:
        os.close(fd)


def _regular(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or path.resolve(strict=True) != path or info.st_size > limit):
        raise ValueError("expected a bounded regular file inside the owned workspace")


def _read(path, limit):
    _regular(path, limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("workspace file exceeds its bound")
    return data


def _save(path, raw):
    pending = path.with_name("." + path.name + ".pending")
    if _exists(path):
        if _read(path, len(raw)) != raw:
            raise ValueError("workspace file differs from its frozen bytes")
        if _exists(pending):
            if _read(pending, len(raw)) != raw:
                raise ValueError("staging receipt contradicts the published file")
            pending.unlink()
        return
    if _exists(pending):
        _regular(pending, len(raw))
        pending.unlink()
    with pending.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    # do not replace a destination that was published while writing
    os.link(pending, path)
    pending.unlink()


def _input_manifest(pins):
    if (not isinstance(pins, dict) or set(pins) != set(INPUTS)
            or any(not isinstance(pin, dict) or set(pin) != {"size", "sha256"}
                   or type(pin["size"]) is not int or not 0 < pin["size"] <= INPUTS[name] or not _sha(pin["sha256"])
                   for name, pin in pins.items())):
        raise ValueError("expected exact PCAP and table input pins")
    return pins


def _stage(target, closing, pins, source):
    payloads = {name: source.read(pin["size"]) for name, pin in sorted(pins.items())}
    if (source.read(1) or any(len(raw) != pins[name]["size"] or sha256(raw).hexdigest() != pins[name]["sha256"]
                             for name, raw in payloads.items())):
        raise ValueError("uploaded inputs differ from the frozen pins")
    if _exists(closing):
        raise ValueError("workspace closure is already in progress")
    target.mkdir(mode=0o700, exist_ok=True)
    with _target_lock(target):
        manifest = target / "inputs.json"
        if _exists(manifest):
            if _read(manifest, CONTROL_LIMIT) != _encode(pins) or any(not _exists(target / name) for name in INPUTS):
                raise ValueError("workspace was staged with different or incomplete inputs")
        else:
            expected = {*INPUTS, *(f".{name}.pending" for name in (*INPUTS, "inputs.json"))}
            if not {path.name for path in target.iterdir()} <= expected:
                raise ValueError("unbound workspace contains unexpected files")
        for name, raw in payloads.items():
            _save(target / name, raw)
        _save(manifest, _encode(pins))
    return {"inputs": pins}


def _expected_files(pins, binaries, attempts):
    if (not isinstance(binaries, dict) or not isinstance(attempts, dict)
            or any(not re.fullmatch(r"[a-f0-9]{32}\.elf", name) or not _sha(pin) for name, pin in binaries.items())
            or any(not re.fullmatch(r"[a-f0-9]{32}", name) or not isinstance(row, dict)
                   or set(row) != {"issued", "terminal"} or not all(_sha(pin) for pin in row.values())
                   for name, row in attempts.items())):
        raise ValueError("expected exact ELF names and acknowledged replay receipt pins")
    files = {name: (pin["size"], pin["sha256"]) for name, pin in pins.items()}
    manifest = _encode(pins)
    files["inputs.json"] = (len(manifest), sha256(manifest).hexdigest())
    files.update({name: (ELF_LIMIT, digest) for name, digest in binaries.items()})
    for attempt, pins in attempts.items():
        prefix = f"replay-receipts/{attempt}/"
        files[prefix + "issued.json"] = (RECEIPT_LIMIT, pins["issued"])
        files[prefix + "terminal.json"] = (RECEIPT_LIMIT, pins["terminal"])
        files[prefix + "acknowledged"] = (0, EMPTY_SHA256)
    return files


def _inventory(root, expected):
    files, directories = [], []
    parents = {part.as_posix() for name in expected for part in PurePosixPath(name).parents}
    parents.add("replay-receipts")  # a stopped endpoint can have created the empty receipt directory

    def walk(directory):
        _directory(directory)
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            if name in expected:
                limit, pin = expected[name]
                if sha256(_read(path, limit)).hexdigest() != pin:
                    raise ValueError("workspace contains a file with a different hash")
                files.append(path)
            elif name in parents:
                walk(path)
                directories.append(path)
            else:
                raise ValueError("workspace contains an unexpected file or directory")

    walk(root)
    return files, directories


def _close(target, closing, pins, binaries, attempts):
    expected = _expected_files(pins, binaries, attempts)
    active = _exists(target)
    if active and _exists(closing):
        raise ValueError("both active and closing workspaces exist")
    if not active and not _exists(closing):
        return {"status": "absent"}
    with _target_lock(target if active else closing):
        if active:
            files, _ = _inventory(target, expected)
            if {path.relative_to(target).as_posix() for path in files} != set(expected):
                raise ValueError("workspace is missing an input, ELF or acknowledged receipt")
            target.rename(closing)
        files, directories = _inventory(closing, expected)
        for path in files:
            path.unlink()
        for directory in directories:
            directory.rmdir()
        closing.rmdir()
    return {"status": "removed"}


def _operation(action, hostname, target, control, source):
    machine = os.uname()
    if (machine.machine != "aarch64" or machine.nodename != hostname or not target.is_absolute()
            or not re.fullmatch(r"nfchain-replay-[a-f0-9]{32}", target.name)):
        raise ValueError("expected the assigned Arm host and exact NFChain workspace")
    _directory(target.parent, private=False)
    closing = target.with_name(target.name + ".closing")
    pins = _input_manifest(control["inputs"])
    if action == "stage" and set(control) == {"inputs"}:
        return _stage(target, closing, pins, source)
    if action == "close" and set(control) == {"inputs", "binaries", "attempts"} and not source.read(1):
        return _close(target, closing, pins, control["binaries"], control["attempts"])
    raise ValueError("expected one bounded workspace operation")


class ReplayWorkspace:
    """A persisted host binding for one private BF3 study directory."""

    def __init__(self, directory, transport):
        self.directory = Path(directory).resolve(strict=True)
        self.transport = transport
        self.binding = json.loads(_read(self.directory / "workspace.json", CONTROL_LIMIT))
        self.endpoint = Path(__file__).read_bytes()
        if self.binding["implementation"] != sha256(self.endpoint).hexdigest():
            raise ValueError("restore the workspace implementation recorded at preparation")
        self.owned = self.binding["owned"]
        self.hostname = self.binding["hostname"]
        self.inputs = _input_manifest(self.binding["inputs"])

    @classmethod
    def prepare(cls, directory, transport, *, parent, hostname, workload, input_sha256):
        """Freeze one UUID and the exact admitted input bytes before using SSH."""
        directory = Path(directory).resolve(strict=True)
        parent = PurePosixPath(parent)
        if (not parent.is_absolute() or ".." in parent.parts or len(parent.parts) < 3
                or not hostname):
            raise ValueError("declare the approved personal target parent and assigned hostname")
        workload = Path(workload).resolve(strict=True)
        expected = {"offered.pcap": input_sha256["pcap"], "tables.bin": input_sha256["tables"]}
        inputs = {}
        for name, limit in INPUTS.items():
            data = _read(workload / name, limit)
            inputs[name] = dict(size=len(data), sha256=sha256(data).hexdigest())
            if inputs[name]["sha256"] != expected[name]:
                raise ValueError("local inputs differ from the admitted workload")
        _input_manifest(inputs)
        path = directory / "workspace.json"
        if _exists(path):
            raise FileExistsError("the study workspace is already bound")
        _save(path, _encode(dict(hostname=hostname, owned=str(parent / ("nfchain-replay-" + uuid4().hex)),
                                 workload=str(workload), inputs=inputs,
                                 implementation=sha256(Path(__file__).read_bytes()).hexdigest())))
        return cls(directory, transport)

    @contextmanager
    def _lock(self):
        with (self.directory / "workspace.lock").open("ab") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def _invoke(self, action, control, payload=b""):
        header = _encode(control)
        if len(header) > CONTROL_LIMIT:
            raise ValueError("workspace control exceeds its bound")
        command = ["timeout", "-k", "2s", "25s", "python3", "-S", "-c", self.endpoint.decode(),
                   action, self.hostname, self.owned]
        try:
            result = self.transport(command, input=header + payload, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=35)
        except subprocess.SubprocessError:
            raise RuntimeError(f"workspace {action} did not return a verified reply") from None
        return json.loads(result.stdout)

    def stage(self):
        with self._lock():
            if _exists(self.directory / "workspace-close.json"):
                raise ValueError("a closed study cannot stage another replay")
            confirmed = self.directory / "workspace-staged.json"
            if _exists(confirmed):
                reply = json.loads(_read(confirmed, CONTROL_LIMIT))
                if reply != {"inputs": self.inputs}:
                    raise ValueError("staging receipt differs from the frozen inputs")
                return reply
            workload = Path(self.binding["workload"])
            inputs = {name: _read(workload / name, pin["size"]) for name, pin in self.inputs.items()}
            if any(sha256(raw).hexdigest() != self.inputs[name]["sha256"] for name, raw in inputs.items()):
                raise ValueError("local inputs changed after preparation")
            reply = self._invoke("stage", {"inputs": self.inputs}, b"".join(inputs[name] for name in sorted(inputs)))
            if reply != {"inputs": self.inputs}:
                raise ValueError("the assigned host did not verify the frozen inputs")
            _save(confirmed, _encode(reply))
            return reply

    def close(self, *, binaries, attempts):
        """Remove only a closed inventory derived from the settled local journals."""
        with self._lock():
            staged = self.directory / "workspace-staged.json"
            if not _exists(staged) or json.loads(_read(staged, CONTROL_LIMIT)) != {"inputs": self.inputs}:
                raise ValueError("closure requires a verified stage result")
            _expected_files(self.inputs, binaries, attempts)
            control = dict(inputs=self.inputs, binaries=binaries, attempts=attempts)
            _save(self.directory / "workspace-close.json", _encode(control))
            complete = self.directory / "workspace-closed.json"
            if _exists(complete):
                return json.loads(_read(complete, CONTROL_LIMIT))
            reply = self._invoke("close", control)
            if reply not in ({"status": "removed"}, {"status": "absent"}):
                raise ValueError("the assigned host did not confirm workspace closure")
            _save(complete, _encode(reply))
            return reply


if __name__ == "__main__":
    os.umask(0o077)
    source = sys.stdin.buffer
    header = source.readline(CONTROL_LIMIT + 1)
    if not header.endswith(b"\n") or len(header) > CONTROL_LIMIT:
        raise ValueError("workspace control exceeds its bound")
    action, hostname, target = sys.argv[1:]
    print(json.dumps(_operation(action, hostname, Path(target), json.loads(header), source), sort_keys=True))
