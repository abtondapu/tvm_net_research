"""RPC finite workload encoding and independent witness readback."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import Struct

from compiler.command_evidence import write_json

MESSAGE_LIMIT = 32768
MAX_MESSAGE_BYTES = 65536
MAX_INPUT = 8 * 1024 * 1024
MAX_FRAGMENTS = 131072
MAX_ASSEMBLY = 64 * 1024 * 1024
WORD = Struct(">I")
FRAGMENT = Struct(">IIII")
RESULT = Struct(">III")
COMPILED_HEADER = Struct(">4sIIIIIIQ")
MAX_BATCH = 64


def encode(arrivals):
    data = bytearray(b"RPC1" + WORD.pack(len(arrivals)))
    for key, sequence, total, payload in arrivals:
        data.extend(FRAGMENT.pack(key, sequence, len(payload), total))
        data.extend(payload)
    return bytes(data)


def fragments(data):
    if not 8 <= len(data) <= MAX_INPUT or data[:4] != b"RPC1":
        raise ValueError("invalid RPC input signature or size")
    count, = WORD.unpack_from(data, 4)
    if not 1 <= count <= MAX_FRAGMENTS or count > (len(data) - 8) // FRAGMENT.size:
        raise ValueError("invalid RPC fragment count")
    position = 8
    capacities = {}
    arrivals = []
    for _ in range(count):
        if position + FRAGMENT.size > len(data):
            raise ValueError("truncated RPC fragment")
        key, sequence, size, total = FRAGMENT.unpack_from(data, position)
        position += FRAGMENT.size
        if size > MAX_MESSAGE_BYTES or position + size > len(data):
            raise ValueError("invalid or truncated RPC fragment payload")
        arrivals.append((key, sequence, total, data[position:position + size]))
        position += size
        if key < MESSAGE_LIMIT and total <= MAX_MESSAGE_BYTES:
            capacities[key] = max(total, capacities.get(key, 0))
    if position != len(data) or sum(capacities.values()) > MAX_ASSEMBLY:
        raise ValueError("unexpected trailing RPC input or excessive assembly size")
    return arrivals


def expected(arrivals, owners, *, owner_major=False):
    states = {}
    sent = bytearray()
    complete = delivered = accepted = 0
    owner_counts = [0] * max(owners, 1)
    for key, sequence, total, payload in arrivals:
        owner = key % owners if owners else 0
        owner_counts[owner] += 1
        expected_total, next_sequence, contents = states.get(key, (0, 0, None))
        previous = len(contents) if contents is not None else 0
        if (key < MESSAGE_LIMIT and sequence == next_sequence and payload
                and total <= MAX_MESSAGE_BYTES and previous + len(payload) <= total
                and (not expected_total or expected_total == total)):
            if contents is None:
                contents = bytearray()
            contents.extend(payload)
            states[key] = total, next_sequence + 1, contents
            status = 2 if len(contents) == total else 1
            accepted += 1
            if status == 2:
                complete += 1
                delivered += total
            sent.extend(RESULT.pack(previous, status, owner))
        else:
            sent.extend(RESULT.pack(0, 0, owner))
    keys = range(MESSAGE_LIMIT)
    if owner_major:
        keys = (key for owner in range(owners) for key in range(owner, MESSAGE_LIMIT, owners))
    for key in keys:
        total, sequence, contents = states.get(key, (0, 0, b""))
        sent.extend(RESULT.pack(total, len(contents), sequence))
        sent.extend(contents)
    return sent, dict(accepted_fragments=accepted, completed_messages=complete,
                      delivered_bytes=delivered, owner_counts=owner_counts)


def audit(data, capture, owners, capacity, cpus, *, batches, owner_major):
    if not 0 <= owners <= 4 or not 0 <= capacity <= 65536:
        raise ValueError("invalid RPC owner or queue configuration")
    if type(owner_major) is not bool or (owner_major and owners < 2):
        raise ValueError("invalid compiled RPC descriptor layout")
    if (owners and (not capacity or capacity & (capacity - 1))) or (not owners and capacity):
        raise ValueError("invalid RPC queue capacity")
    if len(cpus) != owners + 1 or len(set(cpus)) != len(cpus) or any(cpu < 0 for cpu in cpus):
        raise ValueError("invalid RPC CPU allocation")
    default = (int(bool(owners)),) * 2
    desired = tuple(batches)
    if (len(desired) != 2 or (owners and any(not 1 <= n <= min(MAX_BATCH, capacity) for n in desired))
            or (not owners and desired != default)):
        raise ValueError("invalid RPC batch settings")
    arrivals = fragments(data)
    stamp = Struct(">" + "I" * (owners + 1))
    minimum = COMPILED_HEADER.size + stamp.size
    if len(capture) < minimum:
        raise ValueError("truncated RPC replay witness")
    magic, count, active, slots, publish, retire, major, duration = COMPILED_HEADER.unpack_from(capture)
    if ((magic, count, active, slots) != (b"RPCP", len(arrivals), owners, capacity)
            or duration <= 0 or (publish, retire) != desired or major != int(owner_major)):
        raise ValueError("RPC witness differs from the issued replay")
    if stamp.unpack_from(capture, COMPILED_HEADER.size) != tuple(cpus):
        raise ValueError("RPC worker CPU evidence differs from the issued replay")
    oracle, metrics = expected(arrivals, owners, owner_major=owner_major)
    if capture[minimum:] != oracle:
        raise ValueError("RPC decisions, routes, final state or bytes differ from independent execution")
    metrics.update(publish_batch=publish, retire_batch=retire, owner_major=owner_major)
    return dict(metrics, elapsed_ns=duration, fragments=count,
                fragments_per_second=count * 1e9 / duration,
                messages_per_second=metrics["completed_messages"] * 1e9 / duration,
                delivered_bytes_per_second=metrics["delivered_bytes"] * 1e9 / duration)


def audit_epochs(data, capture, owners, capacity, cpus, batches, epochs, count, process_wall_ns, *, owner_major):
    result = audit(data, capture, owners, capacity, cpus, batches=batches, owner_major=owner_major)
    clock_offset = COMPILED_HEADER.size - 8
    if (capture[:4] != b"RPCP" or not isinstance(epochs, list) or len(epochs) != count
            or not epochs or type(process_wall_ns) is not int or process_wall_ns <= 0):
        raise ValueError("invalid RPC replay group")
    checksum = sha256(capture[:clock_offset] + capture[COMPILED_HEADER.size:]).hexdigest()
    elapsed = wall = 0
    for epoch in epochs:
        if not isinstance(epoch, dict):
            raise ValueError("invalid RPC replay epoch")
        duration = epoch.get("elapsed_ns")
        process = epoch.get("wall_ns")
        if (epoch.get("sha256") != checksum or type(duration) is not int or type(process) is not int
                or not 0 < duration <= process):
            raise ValueError("RPC replay epoch differs from its complete witness")
        elapsed += duration
        wall += process
    if epochs[0]["elapsed_ns"] != result["elapsed_ns"] or wall > process_wall_ns:
        raise ValueError("RPC replay intervals differ from the target clock evidence")
    scale = count * 1e9 / elapsed
    return dict(result, epochs=epochs, group_elapsed_ns=elapsed,
                fragments_per_second=result["fragments"] * scale,
                messages_per_second=result["completed_messages"] * scale,
                delivered_bytes_per_second=result["delivered_bytes"] * scale)


BALANCED = (192,) * 12


def workload(seed, length, burst):
    lengths = (length,) * 3 if type(length) is int else tuple(length)
    keys_rng = Random(seed)
    payload_rng = Random(seed)
    lanes = []
    for residue, population in enumerate(BALANCED):
        keys = keys_rng.sample(range(residue, MESSAGE_LIMIT, 12), population)
        pending = [[] for _ in range(12)]
        for ordinal, key in enumerate(keys):
            kind = ordinal % 3
            count = (1, 6, 12)[kind]
            size = lengths[kind]
            for sequence in range(count):
                pending[sequence].append((key, sequence, count * size, payload_rng.randbytes(size)))
        lanes.append([fragment for sequence in pending for fragment in sequence])
    return [fragment for i in range(0, max(map(len, lanes)), burst)
            for lane in lanes for fragment in lane[i:i + burst]]


def prepare(output, seed):
    output.mkdir(parents=True)
    manifest = {}
    for length in (64, 512):
        name = f"bytes-{length}-burst-1"
        data = encode(workload(seed, length, 1))
        records = fragments(data)
        (output / f"{name}.bin").write_bytes(data)
        manifest[name] = dict(sha256=sha256(data).hexdigest(), fragments=len(records),
                              payload_bytes=sum(len(record[3]) for record in records))
    write_json(output / "manifest.json", dict(seed=seed, workloads=manifest))


def _compact_keys(arrivals):
    keys = sorted({key for key, *_ in arrivals})
    # twelve preserves routes for every supported owner count
    return {key: index * 12 + residue
            for residue in range(12)
            for index, key in enumerate(key for key in keys if key % 12 == residue)}


def prepare_burst_pair(output, seed, *, phase_rounds=5, sparse_keys=False):
    """Change four-owner arrival bursts at fixed per-owner fragment order."""
    if type(phase_rounds) is not int or phase_rounds < 1 or type(sparse_keys) is not bool:
        raise ValueError("require positive rounds per phase and a boolean sparse-key choice")
    arrivals = workload(seed, (64, 256, 512), MAX_BATCH)
    compact = _compact_keys(arrivals)
    stride = 13 if sparse_keys else 1
    if max(compact.values()) * stride >= MESSAGE_LIMIT:
        raise ValueError("descriptor keys exceed the message table")
    striped = [(compact[key] * stride, sequence, total, payload) for key, sequence, total, payload in arrivals]
    blocks = [striped[start:start + MAX_BATCH] for start in range(0, len(striped), MAX_BATCH)]
    phase_blocks = phase_rounds * len(BALANCED)
    pulsed = [fragment for start in range(0, len(blocks), phase_blocks)
              for block in sorted(blocks[start:start + phase_blocks], key=lambda block: block[0][0] % 4)
              for fragment in block]

    output.mkdir(parents=True)
    manifest = {}
    for name, records in (("striped", striped), ("pulsed", pulsed)):
        data = encode(records)
        (output / f"{name}.bin").write_bytes(data)
        manifest[name] = dict(sha256=sha256(data).hexdigest(), fragments=len(records),
                              payload_bytes=sum(len(record[3]) for record in records))
    record = dict(seed=seed, block_fragments=MAX_BATCH, phase_blocks=phase_blocks, workloads=manifest)
    if sparse_keys:
        record["sparse_keys"] = True
    write_json(output / "manifest.json", record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    make = actions.add_parser("prepare")
    make.add_argument("directory", type=Path)
    make.add_argument("--seed", type=int, required=True)
    burst_pair = actions.add_parser("prepare-burst-pair", help="vary arrival bursts at fixed four-owner work")
    burst_pair.add_argument("directory", type=Path)
    burst_pair.add_argument("--seed", type=int, required=True)
    burst_pair.add_argument("--phase-rounds", type=int, default=5, help="rounds of 12 publication blocks per phase")
    burst_pair.add_argument("--sparse-keys", action="store_true", help="space descriptor keys without changing routes")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.directory, args.seed)
    else:
        prepare_burst_pair(args.directory, args.seed, phase_rounds=args.phase_rounds, sparse_keys=args.sparse_keys)


if __name__ == "__main__":
    main()
