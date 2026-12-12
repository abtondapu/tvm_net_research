"""Generate legal steering schedules from a verified service ownership proof."""

from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path

from compiler.command_evidence import digest
from compiler.steering.cohort import DEPTH_ROW_BYTES, MAX_EVENTS, SERVICES, TICKETS_PER_SERVICE, strides
from search.mutations import coordinate_moves


LOOKAHEADS = (0, 4, 8, 16, 32)
PROOF = dict(kind="steering-service-ticket-interval-v1", services=SERVICES,
             route_argument=1, ticket_argument=2)
KIND = "steering-service-layout-catalog-v1"
FEATURES = ("workers", "depth_stride_bytes", "lookahead", "peak_owner_events",
            "shared_depth_lines", "events_in_shared_depth_lines")


def admitted_worker(directory):
    directory = Path(directory)
    result = json.loads((directory / "ownership.json").read_bytes())
    if (result.get("proof") != PROOF or result.get("worker_sha256") != digest(directory / "worker.ll")
            or result.get("source_sha256") != digest(directory / "scoped.ep2")):
        raise ValueError("steering placement requires its verified service intervals and lowering")
    return result


def _owner_maps(capacity):
    for owners in range(2, capacity + 1):
        for cuts in combinations(range(1, SERVICES), owners - 1):
            route = tuple(i for i, (start, end) in enumerate(zip((0, *cuts), (*cuts, SERVICES), strict=True))
                          for _ in range(start, end))
            yield route, (*cuts, *(0 for _ in range(3-len(cuts))))
        yield tuple(service % owners for service in range(SERVICES)), (SERVICES+1, owners, 0)


def _features(route, counts, unscoped, line_bytes, stride, lead):
    owners = max(route) + 1
    loads = [unscoped] + [0] * (owners - 1)
    depth_lines = {}
    for service, lane in enumerate(route):
        predicted = counts[service]
        loads[lane] += predicted
        if predicted:
            state_lines = depth_lines.setdefault(service*stride//line_bytes, {})
            state_lines[lane] = state_lines.get(lane, 0) + predicted
    shared = [writers for writers in depth_lines.values() if len(writers) > 1]
    return loads, [owners, stride, lead, max(loads), len(shared), sum(sum(line.values()) for line in shared)]


def catalog(directory, input_sha256, counts, unscoped, cpus, cache_line_bytes):
    if (not 1 <= len(cpus) <= 5 or any(type(cpu) is not int or cpu < 0 for cpu in cpus)
            or len(set(cpus)) != len(cpus)):
        raise ValueError("declare a controller and up to four distinct worker CPUs")
    if (len(counts) != SERVICES or any(type(n) is not int or n < 0 for n in (*counts, unscoped))
            or not 0 < sum(counts) + unscoped <= MAX_EVENTS):
        raise ValueError("declare a bounded event population by service")
    if (type(input_sha256) is not str or len(input_sha256) != 64
            or any(digit not in "0123456789abcdef" for digit in input_sha256)):
        raise ValueError("require the exact finite input digest")
    proof = admitted_worker(directory)
    return dict(kind=KIND, worker_sha256=proof["worker_sha256"], input_sha256=input_sha256,
                cpu_allowance=list(cpus), cache_line_bytes=cache_line_bytes,
                **selector_catalog(counts, unscoped, len(cpus)-1, cache_line_bytes))


def selector_catalog(counts, unscoped, worker_capacity, cache_line_bytes):
    """Generate selector inputs from a population and logical worker capacity."""
    if type(worker_capacity) is not int or not 0 <= worker_capacity <= 4:
        raise ValueError("declare up to four logical steering workers")
    depths = strides(cache_line_bytes)
    reference = "steering-serial"
    rows = [dict(id=reference, assignment="serial", workers=0, depth_stride_bytes=DEPTH_ROW_BYTES,
                 lookahead=8, owner_events=[sum(counts)+unscoped],
                 features=[0, DEPTH_ROW_BYTES, 8, sum(counts)+unscoped, 0, 0])]
    coordinates = {reference: [0, 0, 0, DEPTH_ROW_BYTES, 8]}
    for (route, cuts), stride, lead in product(_owner_maps(worker_capacity), depths, LOOKAHEADS):
        assignment = "".join(map(str, route))
        loads, features = _features(route, counts, unscoped, cache_line_bytes, stride, lead)
        candidate = f"steering-{assignment}-d{stride}-p{lead}"
        rows.append(dict(id=candidate, assignment=assignment, workers=len(loads), depth_stride_bytes=stride,
                         lookahead=lead, owner_events=loads, features=features))
        coordinates[candidate] = [*cuts, stride, lead]
    axes = ["cut_or_interleave", "second_cut_or_owners", "third_cut", "depth_stride", "lookahead"]
    return dict(reference_id=reference, feature_names=list(FEATURES), candidates=rows,
                legal_moves=coordinate_moves(axes, coordinates, reference))


def analytical(candidates):
    """Prefer unshared depth lines, then minimize the busiest owner's work."""
    if candidates.get("kind") != KIND:
        raise ValueError("expected the compiler-generated steering catalog")
    def key(row):
        _, stride, lead, peak, _, overlap = row["features"]
        return bool(overlap), peak, abs(lead - 8), stride, row["id"]
    rank = sorted(candidates["candidates"], key=key)
    encoded = json.dumps(candidates, sort_keys=True, separators=(",", ":")).encode()
    return dict(kind="steering-cache-aware-order-v1", catalog_sha256=sha256(encoded).hexdigest(),
                order=[row["id"] for row in rank])
