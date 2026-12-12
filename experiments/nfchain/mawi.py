"""Generate NFChain replay inputs from pinned public MAWI captures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import gzip
from itertools import islice
from pathlib import Path
import re
import shutil
from struct import Struct
import subprocess
from tempfile import TemporaryDirectory

from compiler.command_evidence import digest
from compiler.nfchain.contract import MASK32, MAX_FRAME, OUTPUT_CURSOR, packet_fields
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_OFFSET
from experiments.nfchain import inputs as fixture
from experiments.nfchain import replay_input


CAPTURE = "200702071400"
CAPTURE_SHA256 = "a64f9a3e51b257d1c3c3913f25b414c2ca9be71306f8405f097d7c39f146761a"
CAPTURE_BYTES = 48 * 1024**2
CAPTURE_DURATION_US = 70_000_000
INSPECT_RECORDS = 262_144
ETHERNET_HEADER = 14
MIN_FRAME = PAYLOAD_SIGNATURE_OFFSET + len(fixture.SIGNATURE)
TCP = 6
DESTINATION_PORT = 443

SECOND = 1_000_000
DOWNLOAD_CHUNK = 4 * 1024**2


def exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("capture ended before the requested eligible packet prefix")
    return data


def download_prefix(case, directory):
    first, last = case["http_range"]
    prefix = directory / "capture.pcap.gz"

    def fetch(start):
        end = min(start + DOWNLOAD_CHUNK - 1, last)
        part = directory / f"range-{start}"
        headers = subprocess.check_output([
            "curl", "--silent", "--show-error", "--fail", "--retry", "2",
            "--retry-max-time", "240", "--max-time", "100", "--max-filesize", str(end - start + 1),
            "--range", f"{start}-{end}", "--dump-header", "-", "--output", str(part), case["source"],
        ], timeout=350)
        ranges = re.findall(rb"(?im)^content-range: bytes (\d+)-(\d+)/(\d+)\r?$", headers)
        if (not ranges or tuple(map(int, ranges[-1][:2])) != (start, end)
                or int(ranges[-1][2]) <= last or part.stat().st_size != end - start + 1):
            raise ValueError(f"unexpected HTTP range {start}-{end} for {case['source']}")
        return part

    with ThreadPoolExecutor(max_workers=4) as workers, prefix.open("wb") as target:
        for part in workers.map(fetch, range(first, last + 1, DOWNLOAD_CHUNK)):
            with part.open("rb") as stream:
                shutil.copyfileobj(stream, target)
            part.unlink()
    return prefix


def packets(path):
    with gzip.open(path, "rb") as capture:
        header = exact(capture, 24)
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[header[:4]]
        major, minor, _, _, snapshot, link = Struct(endian + "HHIIII").unpack(header[4:])
        if (major, minor, link) != (2, 4, 1):
            raise ValueError("expected Ethernet PCAP")
        record = Struct(endian + "4I")
        ports = Struct("!HH")
        start, previous = None, 0
        while True:
            sec, usec, cap, wire = record.unpack(exact(capture, 16))
            if usec >= SECOND or cap > 65535:
                raise ValueError("invalid capture record")
            if start is None:
                start = sec * SECOND + usec
            observed = sec * SECOND + usec - start
            if observed >= CAPTURE_DURATION_US:
                break
            if observed < previous:
                raise ValueError("capture timestamps must be nondecreasing")
            previous = observed
            packet = exact(capture, cap)
            if cap > min(snapshot, wire):
                continue
            offset, ethertype = 14, packet[12:14]
            while ethertype in (b"\x81\x00", b"\x88\xa8"):
                ethertype = packet[offset + 2:offset + 4]
                offset += 4
            if ethertype != b"\x08\x00" or len(packet) < offset + 20:
                continue
            ihl = (packet[offset] & 15) * 4
            protocol = packet[offset + 9]
            if packet[offset] >> 4 != 4 or ihl < 20 or protocol not in (6, 17):
                continue
            if packet[offset + 6] & 0x3f or packet[offset + 7]:
                continue
            transport = offset + ihl
            total = int.from_bytes(packet[offset + 2:offset + 4], "big")
            if len(packet) < transport + (20 if protocol == 6 else 8):
                continue
            source_port, destination_port = ports.unpack_from(packet, transport)
            if protocol == TCP:
                size = (packet[transport + 12] >> 4) * 4
                if size < 20:
                    continue
            else:
                size = int.from_bytes(packet[transport + 4:transport + 6], "big")
                if not 8 <= size <= total - ihl:
                    continue
            if total < ihl + size or offset + total > wire:
                continue
            key = packet[offset + 12:offset + 16], packet[offset + 16:offset + 20], source_port, destination_port
            yield protocol, key, total + ETHERNET_HEADER


def sample(capture):
    """Select one cycle from the first eligible long TCP frames in the fixed census."""
    inspected = 0
    selected = []
    with closing(packets(capture)) as source:
        for protocol, key, length in islice(source, INSPECT_RECORDS):
            if protocol == TCP and MIN_FRAME <= length <= MAX_FRAME and len(selected) < fixture.CYCLE_FRAMES:
                selected.append((key, length))
            inspected += 1
    if inspected != INSPECT_RECORDS or len(selected) != fixture.CYCLE_FRAMES:
        raise ValueError("MAWI capture did not supply the declared census and classifier cycle")
    return selected


def _keys(row):
    source, _, sport, _ = row
    return row, source, sport


def project_frames(case, selected):
    prefix = fixture._packet_prefix()
    nonce = 0x4D41574900000000 | int(case[:8])
    aliases = [{}, {}, {}]
    frames = []
    for ordinal, (original, length) in enumerate(selected):
        keys = tuple(fixture._sparse_key(domain, ids.setdefault(key, len(ids)))
                     for domain, ids, key in zip(fixture.DOMAINS, aliases, _keys(original), strict=True))
        frames.append(fixture._packet(prefix, keys, length, True, nonce, ordinal))

    # parse the actual generated frames using the oracle's NFChain header parser
    # check both directions of equivalence so neither merging nor splitting a key is accepted
    forward = [{}, {}, {}]
    reverse = [{}, {}, {}]
    for ordinal, (frame, (original, length)) in enumerate(zip(frames, selected, strict=True)):
        _, ip, tcp = packet_fields(frame)
        source, destination = ip[6:8]
        sport, dport = tcp[:2]
        flow = (source + destination + sport + dport) & MASK32
        if (len(frame) != length or dport != DESTINATION_PORT
                or int.from_bytes(frame[OUTPUT_CURSOR:OUTPUT_CURSOR + 8], "big") != nonce
                or int.from_bytes(frame[OUTPUT_CURSOR + 8:OUTPUT_CURSOR + 16], "big") != ordinal
                or not frame.endswith(fixture.SIGNATURE)):
            raise ValueError("generated frame changed length, order or classifier signature policy")
        for seen, inverse, original_key, generated in zip(
                forward, reverse, _keys(original), (flow, source, sport), strict=True):
            if seen.setdefault(original_key, generated) != generated or inverse.setdefault(generated, original_key) != original_key:
                raise ValueError("generated classifier key changed the source equivalence relation")
    return frames, fixture._table_bytes()


def prepare_input(case, directory, prefix_dir):
    with TemporaryDirectory(prefix="source-", dir=directory) as temporary:
        source = {
            "source": f"https://mawi.nezu.wide.ad.jp/mawi/samplepoint-F/2007/{case}.dump.gz",
            "http_range": (0, CAPTURE_BYTES - 1),
        }
        capture = (prefix_dir / f"{case}.pcap.gz" if prefix_dir
                   else download_prefix(source, Path(temporary)))
        if capture.stat().st_size != CAPTURE_BYTES or digest(capture) != CAPTURE_SHA256:
            raise ValueError(f"capture prefix {capture} does not match the pinned MAWI source")
        frames, tables = project_frames(case, sample(capture))
    fixture.admit_cycle(directory / "input", frames, tables, tables_sha256=fixture.FILE_SHA256["tables.bin"])
    _, admitted, _ = replay_input.load(directory / "input")
    if admitted != frames:
        raise ValueError("NFChain input admission changed the projected packet sequence")


def prepare(output, prefix_dir=None):
    directory = output / CAPTURE
    output.mkdir(parents=True, exist_ok=True)
    if directory.exists():
        raise FileExistsError(directory)
    with TemporaryDirectory(dir=output) as temporary:
        staged = Path(temporary) / CAPTURE
        staged.mkdir()
        prepare_input(CAPTURE, staged, prefix_dir)
        staged.rename(directory)
    print(directory / "input", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new workload directory")
    parser.add_argument("--prefix-dir", type=Path, help="use local copies of the pinned <capture>.pcap.gz prefixes")
    args = parser.parse_args()
    prepare(args.output.resolve(), args.prefix_dir)


if __name__ == "__main__":
    main()
