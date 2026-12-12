"""Generate legal RPC layouts from the worker, offered fragments and CPU allowance."""

from hashlib import sha256

from compiler.reassembly.cohort import MESSAGE_LIMIT, RESULT, expected, fragments
from compiler.reassembly import placement
from search.mutations import coordinate_moves


DEPTHS = placement.DEPTHS
WIDTHS = placement.WIDTHS
COMPILED_KIND = "alkali-rpc-compiled-layout-catalog-v1"
LOCALITY_SCHEMA = "descriptor-locality-v2"
LOCALITY_FEATURES = ("queued", "owners", "log2_depth", "log2_publish", "log2_retire", "publication_calls",
                     "peak_owner_fragments", "peak_owner_payload_bytes", "retirement_calls_lower_bound",
                     "owner_major", "cross_owner_live_neighbor_fraction")


def _queue_features(arrivals, capacity):
    yield [0, 0, 0, 0], [0, 0, 0, 0, 0, 0, len(arrivals), sum(len(a[3]) for a in arrivals), 0]
    for owners in range(1, capacity):
        routes = [arrival[0] % owners for arrival in arrivals]
        counts = [0] * owners
        payloads = [0] * owners
        for arrival, owner in zip(arrivals, routes, strict=True):
            counts[owner] += 1
            payloads[owner] += len(arrival[3])
        publications = {width: sum(len(set(routes[start:start + width]))
                                   for start in range(0, len(routes), width)) + owners
                        for width in WIDTHS}
        retirements = {width: sum((count + width) // width for count in counts)
                       for width in WIDTHS}
        for depth in DEPTHS:
            for publish in WIDTHS:
                for retire in WIDTHS:
                    yield [owners, depth, publish, retire], [
                        1, owners, depth.bit_length() - 1, publish.bit_length() - 1, retire.bit_length() - 1,
                        publications[publish], max(counts), max(payloads), retirements[retire],
                    ]


def _neighbor_fraction(arrivals, statuses, owners, owner_major):
    if owners < 2:
        return 0.0
    shard, extra = divmod(MESSAGE_LIMIT, owners)
    live = {}
    shared = 0
    for (key, _, _, _), status in zip(arrivals, statuses, strict=True):
        if status == 0:
            continue
        owner = key % owners
        slot = owner * shard + min(owner, extra) + key // owners if owner_major else key
        shared += any(neighbor in live and live[neighbor] != owner for neighbor in (slot - 1, slot + 1))
        if status == 1:
            live[slot] = owner
        else:
            live.pop(slot, None)
    return shared / len(arrivals)


def compiled_catalog(data, placements, cpus):
    capacity = len(cpus)
    if placements["kind"] != placement.KIND or placements["owner_cpus"] != capacity - 1:
        raise ValueError("RPC ownership catalog must match the assigned worker allowance")
    if not 1 <= capacity <= 5 or len(set(cpus)) != capacity or any(type(cpu) is not int or cpu < 0 for cpu in cpus):
        raise ValueError("supply one controller and up to four distinct owner CPUs")
    worker = placements["native"]["admit.ll"]
    if (not isinstance(worker, str) or len(worker) != 64
            or any(char not in "0123456789abcdef" for char in worker)):
        raise ValueError("supply the verified compiled worker SHA-256")
    arrivals = fragments(data)
    body, _ = expected(arrivals, 0)
    statuses = [status for _, status, _ in RESULT.iter_unpack(memoryview(body)[:len(arrivals) * RESULT.size])]
    choices = {}
    locality = {}
    for choice in placements["layouts"]:
        owners, owner_major = choice["owners"], choice["owner_major"]
        choices.setdefault(owners, []).append(choice)
        locality[choice["id"]] = _neighbor_fraction(arrivals, statuses, owners, owner_major)
    rows = []
    for layout, features in _queue_features(arrivals, capacity):
        owners, depth, publish, retire = layout
        for choice in choices.get(owners, ()):
            placement_id, owner_major = choice["id"], choice["owner_major"]
            key = f"{placement_id}-q{depth}-p{publish}-r{retire}" if owners else placement_id
            rows.append(dict(id=key, layout=layout, features=[*features, int(owner_major), locality[placement_id]],
                             placement_id=placement_id, owner_major=owner_major))
    reference = placements["reference_id"]
    moves = coordinate_moves(["owners", "depth", "publish", "retire", "descriptor_order"],
                             {row["id"]: [*row["layout"], int(row["owner_major"])] for row in rows}, reference)
    return dict(kind=COMPILED_KIND, worker_sha256=worker, input_sha256=sha256(data).hexdigest(), cpu_allowance=list(cpus),
                feature_names=list(LOCALITY_FEATURES), reference_id=reference, candidates=rows, legal_moves=moves,
                feature_schema=LOCALITY_SCHEMA)
