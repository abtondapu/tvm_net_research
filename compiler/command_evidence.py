"""Run build commands and retain their output."""

from contextlib import suppress
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory


def executable(name):
    path = shutil.which(name) if name else None
    if path is None:
        raise ValueError(f"cannot find the executable {name}")
    return str(Path(path).resolve())


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def replace_json(path, value):
    with TemporaryDirectory(prefix=".publish-", dir=path.parent) as directory:
        pending = Path(directory) / path.name
        write_json(pending, value)
        with pending.open("rb") as stream:
            os.fsync(stream.fileno())
        pending.replace(path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def same_json(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def command(directory, name, argv, *, timeout_seconds=120, cwd=None):
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0):
        raise ValueError("host command timeout must be finite and positive")
    record = {"argv": argv, "returncode": None, "stdin_sha256": None}
    if cwd is not None:
        record["cwd"] = str(cwd)
    write_json(directory / f"{name}.command.json", record)
    with (directory / f"{name}.stdout").open("wb") as stdout, (directory / f"{name}.stderr").open("wb") as stderr:
        try:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, cwd=cwd, start_new_session=True)
        except OSError as error:
            # only a failed spawn proves non-launch
            # later errors leave the record pending for reconciliation
            record.update(launched=False, launch_error=str(error))
            write_json(directory / f"{name}.command.json", record)
            raise
        with process:
            try:
                process.communicate(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                record["returncode"] = process.wait()
                write_json(directory / f"{name}.command.json", record)
                raise ValueError(f"{name} timed out on the host. Diagnostics are in {directory}")
            except BaseException:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                raise
    record["returncode"] = process.returncode
    write_json(directory / f"{name}.command.json", record)
    result = subprocess.CompletedProcess(argv, process.returncode,
                                         (directory / f"{name}.stdout").read_bytes(),
                                         (directory / f"{name}.stderr").read_bytes())
    if result.returncode:
        raise ValueError(f"{name} failed with exit status {result.returncode}. See {directory / (name + '.stderr')}")
    return result
