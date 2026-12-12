"""Admit exact offered PCAP and NFT1 bytes as a complete NFChain replay cycle."""

import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from compiler.command_evidence import digest, write_json
from compiler.nfchain.app_contract import TABLE_CAPACITIES, WIDE_TABLE_PROFILE
from compiler.nfchain.contract import TABLE_SCHEMAS, decode, validate_tables
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_CONTRACT
from compiler.nfchain.pcap import MAX_PCAP_PRELOAD, frames


KIND = "nfchain-explicit-replay-cycle-v1"
FILES = ("offered.pcap", "tables.bin")
MAX_CAPTURE_BYTES = 24 + MAX_PCAP_PRELOAD * (16 + 1514)
TABLE_CAPACITY = TABLE_CAPACITIES[WIDE_TABLE_PROFILE]


def table_limit(capacity):
    return 4 + sum(4 + capacity * (4 + sum(widths) // 8) for _, _, widths in TABLE_SCHEMAS)


def decode_tables(data, capacity):
    if not data.startswith(b"NFT1"):
        raise ValueError("expected NFT1 table state")
    offset = 4

    def take(length):
        nonlocal offset
        end = offset + length
        if end > len(data):
            raise ValueError("truncated NFT1 table state")
        part = data[offset:end]
        offset = end
        return part

    tables = []
    for name, _, widths in TABLE_SCHEMAS:
        count = int.from_bytes(take(4), "big")
        if not 1 <= count <= capacity:
            raise ValueError("NFT1 row count exceeds the declared table profile or is empty")
        width = sum(widths) // 8
        entries = [dict(key=int.from_bytes(take(4), "big"), value=decode(widths, take(width), "big"))
                   for _ in range(count)]
        tables.append(dict(name=name, entries=entries))
    if offset != len(data):
        raise ValueError("trailing bytes after NFT1 table state")
    validate_tables(tables, capacity=capacity)
    return tables


def load(directory):
    manifest = json.loads((directory / "manifest.json").read_bytes())
    if (set(manifest) != {"kind", "table_profile", "program_contract", "files"}
            or manifest["kind"] != KIND or manifest["table_profile"] != WIDE_TABLE_PROFILE
            or manifest["program_contract"] != PAYLOAD_SIGNATURE_CONTRACT or set(manifest["files"]) != set(FILES)):
        raise ValueError("expected an explicit replay cycle for the NFChain classifier")
    capture, table_path = (directory / name for name in FILES)
    for path, limit in ((capture, MAX_CAPTURE_BYTES), (table_path, table_limit(TABLE_CAPACITY))):
        pin = manifest["files"][path.name]
        if not re.fullmatch("[0-9a-f]{64}", pin) or path.stat().st_size > limit or digest(path) != pin:
            raise ValueError(f"{path.name} exceeds its bound or differs from its pinned bytes")
    cycle = []
    for packet in frames(capture):
        if len(cycle) == MAX_PCAP_PRELOAD:
            raise ValueError("explicit capture exceeds the replay preload limit")
        cycle.append(packet)
    if not cycle:
        raise ValueError("explicit replay capture is empty")
    return manifest, cycle, decode_tables(table_path.read_bytes(), TABLE_CAPACITY)


def prepare(directory, pcap, tables, *, pcap_sha256, tables_sha256):
    if directory.exists():
        raise ValueError("choose a fresh destination")
    directory.parent.mkdir(parents=True, exist_ok=True)
    manifest = dict(kind=KIND, table_profile=WIDE_TABLE_PROFILE, program_contract=PAYLOAD_SIGNATURE_CONTRACT,
                    files=dict(zip(FILES, (pcap_sha256, tables_sha256), strict=True)))
    with TemporaryDirectory(prefix=".nfchain-explicit-", dir=directory.parent) as temporary:
        staged = Path(temporary) / "input"
        staged.mkdir()
        limits = (MAX_CAPTURE_BYTES, table_limit(TABLE_CAPACITY))
        for name, source, limit in zip(FILES, (pcap, tables), limits, strict=True):
            with source.open("rb") as file:
                data = file.read(limit + 1)
            if len(data) > limit:
                raise ValueError(f"{name} exceeds its replay input limit")
            (staged / name).write_bytes(data)
        write_json(staged / "manifest.json", manifest)
        load(staged)
        staged.rename(directory)
    return manifest
