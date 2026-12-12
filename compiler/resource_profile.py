"""Resource limits shared by the NFChain compiler and runtime."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Profile:
    name: str
    selector: int
    workers: int
    contexts: int
    ring_capacity: int
    stages: int
    controllers: int


DEFAULT = "fixed4-v1"
_PROFILE = Profile(DEFAULT, 4, 4, 4, 2, 3, 1)


def get(name=DEFAULT):
    if name != DEFAULT:
        raise ValueError("the replay requires the fixed4-v1 resource profile")
    return _PROFILE


def record(name=DEFAULT):
    return asdict(get(name))


def validate_observed(value, name=DEFAULT):
    expected = record(name)
    if (type(value) is not dict or value.keys() != expected.keys() or
            any(type(value[key]) is not type(wanted) or value[key] != wanted
                for key, wanted in expected.items())):
        raise ValueError("compiled resource limits differ from the selected closed profile")
    return value
