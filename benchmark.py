"""Measurement boundary between tuning and target runners."""

from dataclasses import dataclass
from math import isfinite
from numbers import Integral, Real
from typing import Optional, Protocol, Union


@dataclass(frozen=True)
class TrialRequest:
    """The artifact digest/URI identify the deployment manifest (binary plus runtime settings).

    Workload and protocol IDs are immutable. Each new launch gets its own attempt ID.
    """

    attempt_id: str
    candidate_id: str
    artifact_sha256: str
    artifact_uri: str
    workload_id: str
    protocol_id: str


@dataclass(frozen=True)
class TargetAttempt:
    """A launched invocation. target_runs counts physical traffic runs inside it."""

    request: TrialRequest
    environment_id: str
    evidence_uri: str
    target_runs: int
    target_seconds: float

    def __post_init__(self):
        if not isinstance(self.environment_id, str) or not self.environment_id.strip():
            raise ValueError("a launched attempt requires an environment ID")
        if not isinstance(self.evidence_uri, str) or not self.evidence_uri.strip():
            raise ValueError("a launched attempt requires a raw evidence reference")
        if isinstance(self.target_runs, bool) or not isinstance(self.target_runs, Integral) or self.target_runs < 0:
            raise ValueError("target_runs must be a nonnegative count of physical runs")
        if (not _number(self.target_seconds) or not isfinite(self.target_seconds)
                or self.target_seconds < 0):
            raise ValueError("target_seconds must be finite and nonnegative")


def _number(value):
    return isinstance(value, Real) and not isinstance(value, bool)


@dataclass(frozen=True)
class TrialResult(TargetAttempt):
    correct: bool
    throughput_pps: float
    loss_fraction: float
    p99_latency_us: Optional[float]

    def __post_init__(self):
        super().__post_init__()
        if self.target_runs < 1:
            raise ValueError("a measurement needs at least one physical run")
        if not isinstance(self.correct, bool):
            raise ValueError("correct must be a boolean packet verdict")
        if not _number(self.throughput_pps) or not _number(self.loss_fraction):
            raise ValueError("throughput and loss must be numeric measurements")
        if self.p99_latency_us is not None and (
            not _number(self.p99_latency_us) or not isfinite(self.p99_latency_us) or self.p99_latency_us < 0
        ):
            raise ValueError("p99 latency must be finite and nonnegative when present")


@dataclass(frozen=True)
class FailedTrial(TargetAttempt):
    """May have zero traffic runs if deployment failed after launch."""
    reason: str

    def __post_init__(self):
        super().__post_init__()
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValueError("a failed attempt requires a reason")


class BenchmarkRunner(Protocol):
    def measure(self, request: TrialRequest) -> Union[TrialResult, FailedTrial]:
        """Return a launched outcome or raise TargetUnavailable when no launch occurred."""
        ...


class TargetUnavailable(NotImplementedError):
    """No target run started. Exclude this event from the hardware budget."""


class BF3Unavailable(TargetUnavailable):
    """The BF3 runner could not launch the request."""
