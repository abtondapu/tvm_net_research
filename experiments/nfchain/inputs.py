"""Prepare reproducible NFChain classifier traffic for measured comparisons."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack_into
from tempfile import TemporaryDirectory

from compiler.nfchain.contract import ETH_BITS, IP_BITS, MASK32, OUTPUT_CURSOR, TABLE_SCHEMAS, TCP_BITS, encode
from compiler.nfchain.payload_contract import PAYLOAD_SIGNATURE_OFFSET, PAYLOAD_SIGNATURE_TOKENS
from compiler.nfchain.pcap import pcap
from experiments.nfchain.replay_input import prepare as admit


DOMAINS = ("fid", "source_ip", "source_port")
CYCLE_FRAMES = 4096
SOURCE_SEED = 1457
UNIFORM_SEED = 80117
HOLDOUT_SEED = 27641
FLOW_SHIFT = 26482
SOURCE_XOR = 1
PORT_XOR = 0x4101
DEFAULT_KEY_REMAP = (FLOW_SHIFT, SOURCE_XOR, PORT_XOR)
TABLE_DOMAINS = {
    "firewall_ip_table": "fid", "firewall_tcpport_table": "fid", "priority_table": "fid",
    "err_tracker_table": "fid", "tcp_tracker_table": "source_ip", "lb_table": "source_port",
}
FILE_SHA256 = {
    "offered.pcap": "aec03868d6a894ffba714afa3452ca1f041ac50fb9503556d01a4778899061df",
    "tables.bin": "e1e78025d617b18530152099bef70353ca46d8a40e9b2d6163d4e659560a60b6",
}
UNIFORM_FILE_SHA256 = {
    "offered.pcap": "abbba4db5a043544c9646dbbf1f6918c67ab77944b70bb57e4f9598a28e26394",
    "tables.bin": "a4fcc7377984a000b26256bf5e5cb326f8aa24751d60dbd0b47eeac535ff5d7f",
}
SIGNATURE = b"\0".join(PAYLOAD_SIGNATURE_TOKENS)


def _sparse_key(domain, index):
    if domain == "fid":
        return (0xA0000000 + 0x45D9F3B * index) & MASK32
    if domain == "source_ip":
        return 0x0A000000 + ((0x1015E1 * index) & 0xFFFFFF)
    return 0x8000 + ((31337 * index) & 0x7FFF)


def _seed_values(name, index, widths):
    if name == "firewall_ip_table":
        return [101 + index, 201 + index, 301 + index, 11 + index, int(index > 0)]
    if name == "firewall_tcpport_table":
        return [401 + index, 501 + index, 601 + index, 21 + index, int(index > 1)]
    if name == "priority_table":
        return [0x80000001 if index == 3 else 7 + index, 0xA0000000 + index]
    if name == "err_tracker_table":
        return [0 if index == 3 else 10 + index, 0xB0000000 + index,
                0xFFFFFFF0 if index == 3 else 1000 + index]
    if name == "tcp_tracker_table":
        return [0 if index == 3 else 100 + index, 0xC0000000 + index, 17 + index]
    if name == "lb_table":
        return [(1 << 64) - 8 if index == 3 else 0x0102030405060708 + index,
                0xFFEEDDCCBBAA9988 + index, 41 + index, 51 + index,
                61 + index, 71 + index, 0, 0x1122334455667788 + index]
    return [(0x1234567 + field) & ((1 << width) - 1) for field, width in enumerate(widths)]


def _table_bytes(*, key_remap=DEFAULT_KEY_REMAP):
    flow_shift, source_xor, port_xor = key_remap
    data = bytearray(b"NFT1")
    for table_index, (name, _, widths) in enumerate(TABLE_SCHEMAS):
        domain = TABLE_DOMAINS.get(name)
        if domain is None:
            data += bytes.fromhex("0000000100001234") + encode(widths, _seed_values(name, 0, widths), "big")
            continue
        order = list(range(CYCLE_FRAMES))
        Random(589 + table_index).shuffle(order)
        data += len(order).to_bytes(4, "big")
        for index in order:
            key = _sparse_key(domain, index)
            if domain == "fid":
                key = (key + flow_shift) & MASK32
                # preserve the eight-entry seed cycle of the workload
                seed = index % 8 % 5
            else:
                key ^= source_xor if domain == "source_ip" else port_xor
                seed = index % 4
            data += key.to_bytes(4, "big") + encode(widths, _seed_values(name, seed, widths), "big")
    return bytes(data)


def _packet_prefix():
    ethernet = encode(ETH_BITS, [0x020000000002, 0x020000000001, 0x0800], "big")
    ip = encode(IP_BITS, [0x4600, 0, 1, 0x4000, 0x4006, 0x2468, 0, 0, 0], "big")
    tcp = encode(TCP_BITS, [0, 443, 3, 0x05894096, 0x50, 0x18, 4096, 17, 0], "big")
    header = ethernet + ip + tcp
    padding = bytes((13 * index + 3) % 256 for index in range(OUTPUT_CURSOR - len(header)))
    return header + padding + bytes(PAYLOAD_SIGNATURE_OFFSET - OUTPUT_CURSOR)


def _classifier_frame(prefix, keys, payload, nonce, index, *, key_remap):
    flow, source, port = keys
    flow_shift, source_xor, port_xor = key_remap
    source ^= source_xor
    port ^= port_xor
    destination = (flow + flow_shift - source - port - 443) & MASK32
    frame = bytearray(prefix + payload)
    pack_into(">H", frame, 16, len(frame) - 14)
    pack_into(">II", frame, 26, source, destination)
    pack_into(">H", frame, 38, port)
    pack_into(">QQ", frame, OUTPUT_CURSOR, nonce, index)
    return bytes(frame)


def _packet(prefix, keys, size, late, nonce, index, *, key_remap=DEFAULT_KEY_REMAP):
    padding = bytes(size - PAYLOAD_SIGNATURE_OFFSET - len(SIGNATURE))
    payload = padding + SIGNATURE if late else SIGNATURE + padding
    return _classifier_frame(prefix, keys, payload, nonce, index, key_remap=key_remap)


def _source_keys():
    domains = []
    counts = (CYCLE_FRAMES, 64, 64)
    for index, (domain, active) in enumerate(zip(DOMAINS, counts, strict=True)):
        stride = CYCLE_FRAMES // active
        order = [_sparse_key(domain, i * stride + (13 * i) % stride) for i in range(active)] * stride
        Random(1813 * SOURCE_SEED + 7919 * index).shuffle(order)
        domains.append(order)
    return zip(*domains, strict=True)


def _source_buckets():
    by_source = {}
    for flow, source, port in _source_keys():
        by_source.setdefault(source, []).append((flow, source, port))
    return by_source


def _packets(prefix, seed):
    by_source = _source_buckets()

    rng = Random(seed)
    hot_source = rng.choice(sorted(by_source))
    heavy = by_source[hot_source]
    # the sample uses first-seen source bucket order from the frozen input
    light = rng.sample([row for source, rows in by_source.items() if source != hot_source for row in rows], 1024)
    nonce = 0xB35892109212C431 ^ HOLDOUT_SEED ^ seed
    packets = []

    def emit(keys, size, late):
        packets.append(_packet(prefix, keys, size, late, nonce, len(packets)))

    for burst in range(48):
        for keys in rng.sample(heavy, len(heavy)):
            emit(keys, 1400, late=True)
        for index in range(burst * len(light) // 48, (burst + 1) * len(light) // 48):
            emit(light[index], 256 if index % 2 else 512, late=False)
    return packets


def _check_seed(seed):
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise ValueError("classifier seed must be an unsigned 32-bit integer")


def admit_cycle(output, packets, table_bytes, *, pcap_sha256=None, tables_sha256=None):
    """Encode an ordered classifier cycle under the existing replay input contract."""
    with TemporaryDirectory(prefix="classifier-holdout-") as directory:
        capture = Path(directory) / "offered.pcap"
        tables = Path(directory) / "tables.bin"
        capture_bytes = pcap(packets)
        capture.write_bytes(capture_bytes)
        tables.write_bytes(table_bytes)
        return admit(output, capture, tables,
                     pcap_sha256=sha256(capture_bytes).hexdigest() if pcap_sha256 is None else pcap_sha256,
                     tables_sha256=sha256(table_bytes).hexdigest() if tables_sha256 is None else tables_sha256)


def prepare_uniform(output):
    """Recreate the fixed 4,096-packet uniform comparison input."""
    prefix = _packet_prefix()
    keys = list(_source_keys())
    Random(UNIFORM_SEED).shuffle(keys)
    payloads = tuple(marker.ljust(1400 - PAYLOAD_SIGNATURE_OFFSET, b"Z")
                     for marker in (b"POST Cookie:", b"GET Host:"))
    key_remap = (0, 0, 0)
    packets = [_classifier_frame(prefix, row, payloads[index % 2], UNIFORM_SEED, index, key_remap=key_remap)
               for index, row in enumerate(keys)]
    return admit_cycle(output, packets, _table_bytes(key_remap=key_remap),
                       pcap_sha256=UNIFORM_FILE_SHA256["offered.pcap"], tables_sha256=UNIFORM_FILE_SHA256["tables.bin"])


def prepare(output, *, seed=HOLDOUT_SEED):
    _check_seed(seed)
    prefix = _packet_prefix()
    return admit_cycle(output, _packets(prefix, seed), _table_bytes(),
                       pcap_sha256=FILE_SHA256["offered.pcap"] if seed == HOLDOUT_SEED else None,
                       tables_sha256=FILE_SHA256["tables.bin"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seed", type=int, help="choose the independent traffic seed")
    parser.add_argument("--uniform", action="store_true", help="recreate the fixed uniform classifier input")
    args = parser.parse_args()
    try:
        if args.uniform:
            if args.seed is not None:
                raise ValueError("--uniform uses a fixed seed")
            result = prepare_uniform(args.output)
        else:
            result = prepare(args.output, seed=HOLDOUT_SEED if args.seed is None else args.seed)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError) as error:
        parser.exit(2, f"NFChain classifier holdout failed with {error}\n")


if __name__ == "__main__":
    main()
