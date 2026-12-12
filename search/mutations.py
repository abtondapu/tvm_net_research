"""Evolve layouts using the legal move graph."""

from hashlib import sha256
from itertools import pairwise
import json


POLICIES = {"mutation-ridge": "ridge", "mutation-frozen-ridge": "frozen-ridge"}
COMPILER_EDGES = "compiler-edges-v1"


def compiler_vertices_digest(candidates):
    encoded = json.dumps(sorted(candidates), separators=(",", ":"))
    return sha256(encoded.encode()).hexdigest()


def coordinate_moves(axes, layouts, reference):
    """Connect adjacent placements along each coordinate."""
    keys = sorted(layouts)
    index = {key: i for i, key in enumerate(keys)}
    rows = {key: tuple(value) for key, value in layouts.items()}
    if (len(set(rows.values())) != len(rows) or len(axes) < 2
            or any(len(row) != len(axes) or any(type(n) is not int or n < 0 for n in row)
                   for row in rows.values())
            or rows[reference][0] != 0 or sum(row[0] == 0 for row in rows.values()) != 1):
        raise ValueError("invalid layout coordinates")

    edges = []

    def connect(left, right, rule):
        left, right = sorted((index[left], index[right]))
        edges.append([left, right, rule])

    placed = {key: row for key, row in rows.items() if key != reference}
    if placed:
        connect(reference, min(placed, key=placed.get), "placement")
    for position, axis in enumerate(axes):
        groups = {}
        for key, row in placed.items():
            groups.setdefault(row[:position] + row[position + 1:], []).append((row[position], key))
        for group in groups.values():
            for (_, left), (_, right) in pairwise(sorted(group)):
                connect(left, right, axis)
    return dict(version=COMPILER_EDGES, vertices_sha256=compiler_vertices_digest(keys), edges=sorted(edges))


def describe(catalog):
    graph = catalog.get("legal_moves")
    if type(graph) is not dict or graph.get("version") != COMPILER_EDGES:
        raise ValueError("mutation requires a legal move graph")
    return graph


class MutationSpace:
    def __init__(self, description, candidates):
        self.edges = {key: [] for key in candidates}
        self._load_compiler_edges(description, sorted(candidates))

    def _load_compiler_edges(self, description, candidates):
        if (set(description) != {"version", "vertices_sha256", "edges"} or description["version"] != COMPILER_EDGES
                or type(description["edges"]) is not list):
            raise ValueError("invalid compiler move graph")
        if description["vertices_sha256"] != compiler_vertices_digest(candidates):
            raise ValueError("compiler move vertices differ from the candidate catalog")
        previous = (-1, -1)
        for edge in description["edges"]:
            if type(edge) is not list or len(edge) != 3:
                raise ValueError("invalid compiler move edge")
            left, right, rule = edge
            if (type(left) is not int or type(right) is not int or not 0 <= left < right < len(candidates)
                    or (left, right) <= previous or not isinstance(rule, str) or not rule.strip()):
                raise ValueError("compiler moves require ordered, unique edges between known candidates")
            lhs, rhs = candidates[left], candidates[right]
            self.edges[lhs].append((rhs, rule))
            self.edges[rhs].append((lhs, rule))
            previous = (left, right)

    def select(self, available, seeds, predict, rng, policy, *, settings):
        """Score a fresh population, then offer children of the best scored parents."""
        fresh = rng.choice(available, min(settings.initial_candidates, len(available)), replace=False)
        paths = {str(key): [] for key in fresh}
        eligible = set(available)
        scores = {}

        def fit(ids):
            scores.update(zip(ids, predict(ids), strict=True))

        fit(sorted(set(paths) | set(seeds)))
        for _ in range(settings.mutation_rounds):
            parents = sorted(scores, key=lambda key: (-scores[key], key))[:settings.parents_per_round]
            children = []
            for parent in parents:
                moves = [(key, axis) for key, axis in self.edges[parent]
                         if key not in scores and key not in paths and key in eligible]
                for _ in range(min(len(moves), settings.children_per_parent)):
                    child, axis = moves.pop(int(rng.integers(len(moves))))
                    paths[child] = paths.get(parent, []) + [[parent, axis, child]]
                    children.append(child)
            if children:
                fit(children)
        offered = {key: path for key, path in paths.items() if key in eligible}
        key = min(offered, key=lambda key: (-scores[key], key))
        trace = json.dumps(offered, sort_keys=True, separators=(",", ":"))
        reason = dict(policy=policy, path=offered[key], offered=len(offered), scored=len(scores),
                      sha256=sha256(trace.encode()).hexdigest())
        return key, json.dumps(reason, sort_keys=True, separators=(",", ":"))
