"""Project a prepared NFChain pipeline catalog into legal search moves."""

from collections import defaultdict

from compiler.nfchain import pipeline
from compiler.schedules.moves import pipeline_moves
from search.mutations import compiler_vertices_digest


POLICIES = (pipeline.POLICY, pipeline.KEYED_POLICY)


def search_catalog(catalog):
    if catalog.get("policy") not in POLICIES:
        raise ValueError("expected the compiler-derived NFChain pipeline catalog")
    rows = catalog["candidates"]
    graph = pipeline_moves((row["id"], row["cuts"], row["replicas"]) for row in rows if "graph" not in row)
    if "graph_plan_sha256" in catalog:
        graph = _with_graph_moves(catalog, graph)
    elif any("graph" in row for row in rows):
        raise ValueError("graph candidate moves require the frozen nomination")
    return {**catalog, "legal_moves": graph}


def _with_graph_moves(catalog, contiguous):
    rows = catalog["candidates"]
    keys = sorted(row["id"] for row in rows)
    if len(keys) != len(set(keys)):
        raise ValueError("graph and contiguous candidates must have distinct identities")
    positions = {key: i for i, key in enumerate(keys)}
    base_keys = sorted(row["id"] for row in rows if "graph" not in row)
    groups = defaultdict(list)
    for row in rows:
        if "graph" in row:
            groups[row["graph"]].append(row)
    if not groups or catalog["reference_id"] not in base_keys:
        raise ValueError("expected graph shapes and a common compiler reference")
    reference = positions[catalog["reference_id"]]

    def remap(edges, ids):
        return [[positions[ids[left]], positions[ids[right]], rule] for left, right, rule in edges]

    edges = remap(contiguous["edges"], base_keys)
    for allocations in groups.values():
        ids = sorted(row["id"] for row in allocations)
        replicas = pipeline_moves((row["id"], (), row["replicas"]) for row in allocations)
        edges.extend(remap(replicas["edges"], ids))
        roots = [row for row in allocations if all(copies == 1 for copies in row["replicas"])]
        if len(roots) != 1:
            raise ValueError("each graph partition needs its single-worker-per-stage realization")
        entry = positions[roots[0]["id"]]
        edges.append([min(reference, entry), max(reference, entry), "partition"])
    return dict(version=contiguous["version"], vertices_sha256=compiler_vertices_digest(keys), edges=sorted(edges))
