"""Generate and read seeded request-steering workloads."""

import argparse
from heapq import heappop, heappush
from pathlib import Path
from random import Random
from struct import Struct


EVENT = Struct(">4I")
MAX_EVENTS = 500000
SERVICES = 16
TICKETS_PER_SERVICE = 131072
DEPTH_ROW_BYTES = 16


def strides(cache_line_bytes):
    if (type(cache_line_bytes) is not int or not DEPTH_ROW_BYTES <= cache_line_bytes <= 4096
            or cache_line_bytes & (cache_line_bytes - 1)):
        raise ValueError("declare a power-of-two cache line size from 16 to 4096 bytes")
    return tuple(sorted({DEPTH_ROW_BYTES, cache_line_bytes}))


def events(data):
    if not data or len(data) % EVENT.size or len(data) // EVENT.size > MAX_EVENTS:
        raise ValueError("expected a bounded steering event trace")
    for operation, service, ticket, queue in EVENT.iter_unpack(data):
        if (operation not in (1, 2) or (operation == 1 and queue)
                or max(service, ticket, queue) >= 1 << 31):
            raise ValueError("invalid wire event")
        yield operation, service, ticket, queue


def _scoped(service, ticket):
    return service < SERVICES and ticket // TICKETS_PER_SERVICE == service


def population(data):
    counts, rejected = [0] * SERVICES, 0
    for _, service, ticket, _ in events(data):
        if _scoped(service, ticket):
            counts[service] += 1
        else:
            rejected += 1
    return counts, rejected


def workload(seed, requests, *, burstiness):
    """Interleave variable-time completions, service bursts and stale retries."""
    if (type(seed) is not int or type(requests) is not int or not 16 <= requests <= MAX_EVENTS // 4
            or type(burstiness) is not int or not 0 <= burstiness <= 100):
        raise ValueError("choose a bounded workload and a burst percentage")
    rng = Random(seed)
    depths = [[0] * 4 for _ in range(SERVICES)]
    used = [0] * SERVICES
    outstanding = []
    data = bytearray()

    def complete(until):
        while outstanding and outstanding[0][0] <= until:
            _, service, ticket, queue = heappop(outstanding)
            data.extend(EVENT.pack(2, service, ticket, queue + 1))
            depths[service][queue] -= 1

    for arrival in range(requests):
        complete(arrival)
        service = (arrival // 512) % SERVICES if rng.randrange(100) < burstiness else rng.randrange(SERVICES)
        if used[service] == TICKETS_PER_SERVICE:
            raise ValueError("workload exhausted a service's ticket interval")
        ticket = service*TICKETS_PER_SERVICE + (used[service]*12289 + seed) % TICKETS_PER_SERVICE
        used[service] += 1
        queue = min(range(4), key=depths[service].__getitem__)
        depths[service][queue] += 1
        data.extend(EVENT.pack(1, service, ticket, 0))
        if rng.random() < 0.10:
            other = (service + rng.randrange(1, SERVICES)) % SERVICES
            data.extend(EVENT.pack(1, other, ticket, 0))
        if rng.random() < 0.06:
            data.extend(EVENT.pack(1, service, ticket, 0))
        delay = rng.randrange(1, 129) if rng.random() < 0.85 else rng.randrange(256, 4097)
        heappush(outstanding, (arrival + delay, service, ticket, queue))
    complete(float("inf"))
    return bytes(data)


def pack_tickets(data, dispersed_services):
    """Pack ticket IDs by first appearance outside the declared dispersed intervals."""
    dispersed = tuple(dispersed_services)
    if (any(type(service) is not int or not 0 <= service < SERVICES for service in dispersed)
            or len(set(dispersed)) != len(dispersed)):
        raise ValueError("declare distinct dispersed service IDs in range")
    keep = set(dispersed)
    aliases = {}
    counts = [0] * SERVICES
    packed = bytearray()
    for operation, service, ticket, queue in events(data):
        owner = ticket // TICKETS_PER_SERVICE
        if owner < SERVICES and owner not in keep:
            if ticket not in aliases:
                aliases[ticket] = owner * TICKETS_PER_SERVICE + counts[owner]
                counts[owner] += 1
            ticket = aliases[ticket]
        packed.extend(EVENT.pack(operation, service, ticket, queue))
    return bytes(packed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new binary event file")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--requests", type=int, required=True)
    parser.add_argument("--burstiness", type=int, required=True)
    parser.add_argument("--dispersed-service", action="append", type=int)
    args = parser.parse_args()
    try:
        data = workload(args.seed, args.requests, burstiness=args.burstiness)
        if args.dispersed_service is not None:
            data = pack_tickets(data, args.dispersed_service)
        with args.output.open("xb") as output:
            output.write(data)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Cannot prepare steering input due to {error}\n")


if __name__ == "__main__":
    main()
