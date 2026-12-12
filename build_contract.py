"""Host build and immutable deployment resolution, separate from target trials."""

from dataclasses import dataclass
from math import isfinite
from numbers import Real
import re
from typing import Protocol


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class BuildRequest:
    build_id: str
    candidate_id: str
    specification_sha256: str
    specification_uri: str
    workload_id: str
    protocol_id: str

    def __post_init__(self):
        if not all(_text(getattr(self, field)) for field in
                   ("build_id", "candidate_id", "specification_uri", "workload_id", "protocol_id")):
            raise ValueError("a build request requires its identity, immutable specification and scope")
        if not _digest(self.specification_sha256):
            raise ValueError("build specification requires a SHA-256 digest")


@dataclass(frozen=True)
class BuildOutcome:
    request: BuildRequest
    evidence_uri: str
    host_seconds: float | None

    def __post_init__(self):
        if not isinstance(self.request, BuildRequest) or not _text(self.evidence_uri):
            raise ValueError("a build outcome requires its exact request and durable evidence")
        if self.host_seconds is not None and (
            isinstance(self.host_seconds, bool) or not isinstance(self.host_seconds, Real)
            or not isfinite(self.host_seconds) or self.host_seconds < 0
        ):
            raise ValueError("host build seconds must be finite and nonnegative, or unknown")


@dataclass(frozen=True)
class BuildResult(BuildOutcome):
    artifact_sha256: str
    artifact_uri: str
    cache_hit: bool

    def __post_init__(self):
        super().__post_init__()
        if not _digest(self.artifact_sha256) or not _text(self.artifact_uri):
            raise ValueError("a completed build requires an immutable deployment manifest")
        if type(self.cache_hit) is not bool:
            raise ValueError("cache_hit must be a boolean")


@dataclass(frozen=True)
class IdentifiedBuildResult(BuildResult):
    effective_deployment_id: str

    def __post_init__(self):
        super().__post_init__()
        if not _text(self.effective_deployment_id) or any(char.isspace() for char in self.effective_deployment_id):
            raise ValueError("an identified build requires the adapter's effective deployment identity")


@dataclass(frozen=True)
class BuildFailure(BuildOutcome):
    reason: str

    def __post_init__(self):
        super().__post_init__()
        if not _text(self.reason):
            raise ValueError("a failed build requires its original diagnostic")


class DeploymentBuilder(Protocol):
    def build(self, request: BuildRequest) -> BuildResult | BuildFailure:
        """Materialize the selected deployment and persist an attempt-specific receipt."""
        ...

    def validate(self, result: BuildResult) -> None:
        """Read-only check of the manifest and its artifacts before target issuance."""
        ...

    def recover(self, request: BuildRequest) -> BuildResult | BuildFailure | None:
        """Read the authoritative receipt without starting another build or target run."""
        ...
