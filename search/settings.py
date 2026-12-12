"""Parameters shared by the frozen and adaptive search policies."""

from dataclasses import dataclass
import json
from math import isfinite


@dataclass(frozen=True)
class SearchSettings:
    ridge_alpha: float = 1.0
    exploration_fraction: float = 0.20
    initial_candidates: int = 32
    parents_per_round: int = 4
    mutation_rounds: int = 3
    children_per_parent: int = 1

    def __post_init__(self):
        integers = (self.initial_candidates, self.parents_per_round, self.mutation_rounds, self.children_per_parent)
        if any(type(value) is not int or value <= 0 for value in integers):
            raise ValueError("population, parent, round and child counts must be positive integers")
        if type(self.ridge_alpha) not in (int, float) or not isfinite(self.ridge_alpha) or self.ridge_alpha < 0:
            raise ValueError("ridge_alpha must be finite and nonnegative")
        if type(self.exploration_fraction) not in (int, float) or not 0 <= self.exploration_fraction <= 1:
            raise ValueError("exploration_fraction must be in [0, 1]")

    @classmethod
    def load(cls, path):
        if path is None:
            return cls()
        try:
            return cls(**json.loads(path.read_bytes()))
        except TypeError as error:
            raise ValueError("search settings must be a JSON object with known fields") from error
