"""Ethernet PCAP input and replay limits."""

import hashlib
from pathlib import Path
import struct


PCAP_HEADER = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
MAX_PCAP_PRELOAD = 4096


def digest(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def frames(path):
    """Read Ethernet classic PCAP strictly, including incomplete final records."""
    with Path(path).open("rb") as reader:
        yield from pcap_frames(reader)


def pcap(frames):
    return PCAP_HEADER + b"".join(
        struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame for frame in frames)


def pcap_frames(reader):
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
               b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}
    header = reader.read(24)
    if len(header) != 24 or header[:4] not in formats:
        raise ValueError("expected a complete classic-PCAP header")
    endian, fraction_limit = formats[header[:4]]
    major, minor, _, _, snaplen, network = struct.unpack(endian + "HHIIII", header[4:])
    if (major, minor, network) != (2, 4, 1) or snaplen < 150:
        raise ValueError("expected Ethernet PCAP 2.4 with a sufficient snapshot length")
    while record := reader.read(16):
        if len(record) != 16:
            raise ValueError("capture contains a truncated record header")
        _, fraction, captured, wire = struct.unpack(endian + "IIII", record)
        if captured != wire or not 150 <= captured <= min(snaplen, 1514) or fraction >= fraction_limit:
            raise ValueError("capture contains a truncated packet")
        frame = reader.read(captured)
        if len(frame) != captured:
            raise ValueError("capture contains a truncated packet")
        yield frame
