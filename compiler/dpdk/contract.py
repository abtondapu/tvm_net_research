"""Replay arguments, worker counts, and Arm ELF checks."""

from pathlib import Path


VERSION = "24.11.8"


def lcore_mapping(cpus):
    return ",".join(f"{lcore}@{cpu}" for lcore, cpu in enumerate(cpus))


def mixed_radix_worker_calls(frames, replicas):
    counts, stride = [], 1
    for copies in replicas:
        cycles, remainder = divmod(frames, stride * copies)
        counts.extend(cycles * stride + min(stride, max(0, remainder - copy * stride))
                      for copy in range(copies))
        stride *= copies
    return counts


def eal_arguments(cpus):
    return ["--lcores", lcore_mapping(cpus), "--main-lcore", "0", "--no-huge", "--no-pci", "--no-shconf",
            "--no-telemetry", "--iova-mode=va", "-m", "128"]


def target(path, *, object_file=False):
    with Path(path).open("rb") as stream:
        header = stream.read(20)
    kind = int.from_bytes(header[16:18], "little")
    if (header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != 183
            or kind not in ((1,) if object_file else (2, 3))):
        raise ValueError(f"expected an admitted AArch64 ELF target at {path}")
    return {"class": 64, "byte_order": "little", "type": kind, "machine": 183}


def executable_target(path):
    """ET_DYN also describes shared libraries, so require a program entry point."""
    metadata = target(path)
    with Path(path).open("rb") as stream:
        header = stream.read(32)
    if len(header) != 32 or int.from_bytes(header[24:32], "little") == 0:
        raise ValueError(f"expected a nonzero ELF entry point in {path}")
    return metadata
