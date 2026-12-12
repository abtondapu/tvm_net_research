"""Project admitted contiguous pipelines into the search journal's move format."""

from collections import defaultdict
from itertools import combinations, pairwise

from search.mutations import COMPILER_EDGES, compiler_vertices_digest


def pipeline_moves(decisions):
    """Only connect realized schedules from the same source and target."""
    decisions = sorted(decisions, key=lambda row: row[0])
    ids = [key for key, _, _ in decisions]
    rows = [(tuple(cuts), tuple(replicas)) for _, cuts, replicas in decisions]
    index = {row: i for i, row in enumerate(rows)}
    if len(set(ids)) != len(ids) or len(index) != len(rows):
        raise ValueError("compiler moves require unique candidate IDs and decisions")
    edges, slides = [], defaultdict(list)

    def connect(left, right, rule):
        edges.append([min(left, right), max(left, right), rule])

    for current, (cuts, replicas) in enumerate(rows):
        for stage, copies in enumerate(replicas):
            grown = replicas[:stage] + (copies + 1,) + replicas[stage + 1:]
            if (cuts, grown) in index:
                connect(current, index[cuts, grown], "replica")
        for donor, recipient in combinations(range(len(replicas)), 2):
            if replicas[donor] == 1:
                continue
            transferred = list(replicas)
            transferred[donor] -= 1
            transferred[recipient] += 1
            destination = (cuts, tuple(transferred))
            if destination in index:
                connect(current, index[destination], "replica-transfer")
        for boundary, cut in enumerate(cuts):
            other_cuts = cuts[:boundary] + cuts[boundary + 1:]
            slides[boundary, other_cuts, replicas].append((cut, current))
            if replicas[boundary:boundary + 2] == (1, 1):
                joined = replicas[:boundary] + replicas[boundary + 1:]
                if (other_cuts, joined) in index:
                    connect(current, index[other_cuts, joined], "stage")

    for group in slides.values():
        for (_, left), (_, right) in pairwise(sorted(group)):
            connect(left, right, "cut")
    return dict(version=COMPILER_EDGES, vertices_sha256=compiler_vertices_digest(ids), edges=sorted(edges))
