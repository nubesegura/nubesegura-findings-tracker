"""What a successful scan looked at (design 3.5). A finding that is absent from a report closes only when this says
that the report could have had it."""

from dataclasses import dataclass
from typing import Protocol

from findings_tracker.domain.identity import (
    CheckovIdentity,
    EcrIdentity,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
)


class Evidence(Protocol):
    def evaluates(self, identity: Identity) -> bool:
        """Whether the absence of this finding proves that it is gone."""
        ...


@dataclass(frozen=True)
class Paths:
    """The files of a scan. A path in none of these sets is one that git no longer has."""

    # Targets in which something could be found.
    looked_at: frozenset[str]
    # Targets that prove nothing, and tracked files that the tool could read and did not scan.
    not_looked_at: frozenset[str]

    def evaluates(self, path: str) -> bool:
        return path in self.looked_at or path not in self.not_looked_at


@dataclass(frozen=True)
class CheckovEvidence:
    paths: Paths
    rules_run: frozenset[str]
    # (rule, file, resource) of the NOT-EVALUATED rows.
    not_evaluated: frozenset[tuple[str, str, str]]

    def evaluates(self, identity: Identity) -> bool:
        return (
            isinstance(identity, CheckovIdentity)
            and identity.rule in self.rules_run
            and (identity.rule, identity.file, identity.resource) not in self.not_evaluated
            and self.paths.evaluates(identity.file)
        )


@dataclass(frozen=True)
class PipAuditEvidence:
    paths: Paths
    # (file, normalized package) of the skipped packages.
    not_evaluated: frozenset[tuple[str, str]]

    def evaluates(self, identity: Identity) -> bool:
        return (
            isinstance(identity, PipAuditIdentity)
            and (identity.file, identity.package) not in self.not_evaluated
            and self.paths.evaluates(identity.file)
        )


@dataclass(frozen=True)
class GitleaksEvidence:
    # (first commit, file, rule, line) of each line of `.gitleaksignore`.
    exclusions: frozenset[tuple[str, str, str, int]]

    def evaluates(self, identity: Identity) -> bool:
        """A leak that the history has seen is gone when it is absent. One only of the files is still in the history,
        so it needs its exclusion."""
        if not isinstance(identity, GitleaksIdentity):
            return False
        line = (identity.first_commit, identity.file, identity.rule, identity.origin_line)
        return not identity.files_only or line in self.exclusions


@dataclass(frozen=True)
class EcrEvidence:
    """A successful report has every listed image whole, and an image that it does not list is retired: any finding
    that is absent is gone."""

    def evaluates(self, identity: Identity) -> bool:
        return isinstance(identity, EcrIdentity)
