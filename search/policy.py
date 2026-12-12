"""Sequential search over one fixed pool. The policy only receives acquired labels."""

from dataclasses import dataclass
from math import isfinite
from numbers import Real
from typing import AbstractSet, Sequence

import numpy as np
from sklearn.linear_model import Ridge

from benchmark import FailedTrial, TrialRequest, TrialResult
from search import mutations
from search.settings import SearchSettings


JOURNAL_POLICIES = ("coverage", *mutations.POLICIES)
MIN_MODEL_OBSERVATIONS = 4


@dataclass(frozen=True)
class Observation:
    candidate_id: str
    utility: float | None  # None consumes a trial but supplies no performance label

    def __post_init__(self):
        if self.utility is not None and (isinstance(self.utility, bool) or not isfinite(self.utility) or self.utility <= 0):
            raise ValueError("utility must be positive and finite, or None")


def target_observation(
    result: TrialResult | FailedTrial, *, expected_request: TrialRequest, environment_id: str, max_loss: float,
) -> Observation:
    """Match a launched attempt to its issued request before evaluating eligibility."""
    if not isinstance(result, (TrialResult, FailedTrial)):
        raise ValueError("expected a measurement or a recorded failure")
    if result.request != expected_request:
        raise ValueError("target result does not match the issued trial request")
    if result.environment_id != environment_id:
        raise ValueError("target result belongs to a different environment")
    if isinstance(max_loss, bool) or not isinstance(max_loss, Real) or not 0 <= max_loss <= 1:
        raise ValueError("max_loss must be a fraction in [0, 1]")
    utility = None
    if isinstance(result, TrialResult) and result.correct:
        if 0 <= result.loss_fraction <= max_loss and isfinite(result.throughput_pps) and result.throughput_pps > 0:
            utility = result.throughput_pps
    return Observation(result.request.candidate_id, utility)


class CandidatePool:
    def __init__(self, candidates: list[dict], feature_names: list[str], reference_id: str):
        if not candidates or not feature_names or len(set(feature_names)) != len(feature_names):
            raise ValueError("expected candidates and unique feature names")
        ordered = sorted(candidates, key=lambda row: row["id"])
        self.ids = tuple(row["id"] for row in ordered)
        self.index = {key: i for i, key in enumerate(self.ids)}
        if len(self.index) != len(self.ids) or reference_id not in self.index:
            raise ValueError("candidate IDs must be unique and include the reference")
        self.reference_id = reference_id
        features = np.asarray([row["features"] for row in ordered], dtype=float)
        if features.shape != (len(ordered), len(feature_names)) or not np.isfinite(features).all():
            raise ValueError("expected one finite numeric value per feature per candidate")
        scale = features.std(axis=0)
        varying = np.ptp(features, axis=0) > 0
        self.x = (features[:, varying] - features[:, varying].mean(axis=0)) / scale[varying]


def propose(
    pool: CandidatePool, observations: Sequence[Observation], policy: str, seed: int,
    *, frozen_count: int = MIN_MODEL_OBSERVATIONS,
    mutation_space: mutations.MutationSpace | None = None,
    excluded: AbstractSet[str] = frozenset(),
    settings: SearchSettings = SearchSettings(),
) -> tuple[str, str]:
    """Return candidate ID and reason. Proposing again from the same history is deterministic."""
    if policy not in JOURNAL_POLICIES:
        raise ValueError(f"unknown policy {policy}")
    if policy in mutations.POLICIES and mutation_space is None:
        raise ValueError("mutation policy requires frozen legal moves")
    scorer = mutations.POLICIES.get(policy)
    if type(frozen_count) is not int or frozen_count < MIN_MODEL_OBSERVATIONS:
        raise ValueError("frozen scoring needs at least four opening attempts")
    if not observations:
        return pool.reference_id, "reference"

    seen = {pool.index[o.candidate_id] for o in observations}
    available = np.array([i for i, key in enumerate(pool.ids) if i not in seen and key not in excluded], dtype=int)
    if not available.size:
        raise ValueError("candidate pool exhausted")
    rng = np.random.default_rng([seed, len(observations)])

    def pick(indices, reason):
        return pool.ids[int(rng.choice(indices))], reason

    # a retry costs an attempt. Aggregate valid repeats so one candidate has one vote
    by_id = {}
    fitting_history = observations[:frozen_count] if scorer == "frozen-ridge" else observations
    for obs in fitting_history:
        if obs.utility is not None:
            by_id.setdefault(pool.index[obs.candidate_id], []).append(obs.utility)

    if policy == "coverage" or len(by_id) < MIN_MODEL_OBSERVATIONS:
        nearest = np.full(len(available), np.inf)
        for i in sorted(seen):
            distances = ((pool.x[available] - pool.x[i]) ** 2).sum(axis=1)
            nearest = np.minimum(nearest, distances)
        return pick(available[np.isclose(nearest, nearest.max(), rtol=1e-10, atol=1e-12)], "coverage")
    if rng.random() < settings.exploration_fraction:
        return pick(available, "uniform")

    x_train = pool.x[list(by_id)]
    y = np.log([np.median(values) for values in by_id.values()])
    if not pool.x.shape[1] or np.all(y == y[0]):
        return pick(available, "no-signal")
    model = Ridge(alpha=settings.ridge_alpha, solver="svd")
    model.fit(x_train, y)
    measured_parents = {obs.candidate_id for obs in observations if obs.utility is not None}
    return mutation_space.select([pool.ids[i] for i in available], measured_parents,
                                 lambda ids: model.predict(pool.x[[pool.index[key] for key in ids]]), rng, policy,
                                 settings=settings)
