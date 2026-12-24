"""The identity of a finding for each tool (design 4.6), versioned and never with the line, and how the findings of a
report are paired with the stored ones."""

import hashlib
import json
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace

from findings_tracker.domain.report import Severity

IDENTITY_VERSION = 1


@dataclass(frozen=True)
class CheckovIdentity:
    rule: str
    file: str
    resource: str
    # Position among equal findings of one report, from 1.
    number: int


@dataclass(frozen=True)
class PipAuditIdentity:
    file: str
    # Normalized (`package_name`).
    package: str
    # Every identifier that a report has given to this vulnerability.
    identifiers: frozenset[str]


@dataclass(frozen=True)
class GitleaksIdentity:
    rule: str
    file: str
    first_commit: str
    # Every commit in which a report has seen this value.
    commits: frozenset[str]
    # Position among different values or copies of the same first commit, from 1.
    number: int
    # No history scan has seen it yet, so its absence proves nothing.
    files_only: bool
    # The line when it was opened; `.gitleaksignore` names a leak only of the files with it.
    origin_line: int


type Identity = CheckovIdentity | PipAuditIdentity | GitleaksIdentity


@dataclass(frozen=True)
class Attributes:
    """What a report says about a finding and may change without changing the finding."""

    line: int | None = None
    rule_name: str | None = None
    check_status: str | None = None
    versions: tuple[str, ...] = ()
    fix_versions: tuple[str, ...] = ()


@dataclass(frozen=True)
class Observation:
    """One finding of a report, in the common format of every tool."""

    identity: Identity
    severity: Severity | None
    attributes: Attributes


@dataclass(frozen=True)
class Stored:
    """What the pairing needs to know about a stored finding."""

    identity: Identity
    open: bool


@dataclass(frozen=True)
class Match:
    observation: Observation
    # Indexes of the stored findings that are this one; empty for a new finding. Only pip-audit can give several, when
    # the database joins identifiers that used to be apart.
    stored: tuple[int, ...] = ()


@dataclass(frozen=True, order=True)
class FindingKey:
    """Its text is the sort key of the finding in the table."""

    version: int
    digest: str

    def __str__(self) -> str:
        return f"K#v{self.version}#{self.digest}"


def package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def key_of(identity: Identity) -> FindingKey:
    """The key of a finding when it opens. A stored finding keeps it, also when more identifiers or commits arrive."""
    match identity:
        case CheckovIdentity():
            parts = ["checkov", identity.rule, identity.file, identity.resource, str(identity.number)]
        case PipAuditIdentity():
            parts = ["pip-audit", identity.file, identity.package, min(identity.identifiers)]
        case GitleaksIdentity():
            parts = ["gitleaks", identity.rule, identity.file, identity.first_commit, str(identity.number)]
    return FindingKey(IDENTITY_VERSION, hashlib.sha256(json.dumps(parts).encode()).hexdigest())


def accumulate(stored: Identity, seen: Identity) -> Identity:
    """The identity of a stored finding after a report that has it."""
    if isinstance(stored, PipAuditIdentity) and isinstance(seen, PipAuditIdentity):
        return replace(stored, identifiers=stored.identifiers | seen.identifiers)
    if isinstance(stored, GitleaksIdentity) and isinstance(seen, GitleaksIdentity):
        return replace(stored, commits=stored.commits | seen.commits, files_only=stored.files_only and seen.files_only)
    return stored


def pair(observed: Sequence[Observation], stored: Sequence[Stored]) -> list[Match]:
    """Which finding of the report is which stored one. A stored finding in no match is absent from the report."""
    return [*_pair_checkov(observed, stored), *_pair_pip_audit(observed, stored), *_pair_gitleaks(observed, stored)]


def _pair_checkov(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    known = {s.identity: index for index, s in enumerate(stored) if isinstance(s.identity, CheckovIdentity)}
    for observation in observed:
        if isinstance(observation.identity, CheckovIdentity):
            index = known.get(observation.identity)
            yield Match(observation, () if index is None else (index,))


def _pair_pip_audit(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    """Rows and stored findings of one package of one file that share any identifier are one vulnerability."""
    # Each group: the file and package, the identifiers, the rows and the stored indexes.
    groups: list[tuple[tuple[str, str], set[str], list[Observation], list[int]]] = []

    def add(identity: PipAuditIdentity, rows: list[Observation], indexes: list[int]) -> None:
        where = (identity.file, identity.package)
        identifiers = set(identity.identifiers)
        for group in [g for g in groups if g[0] == where and g[1] & identifiers]:
            groups.remove(group)
            identifiers |= group[1]
            rows = group[2] + rows
            indexes = group[3] + indexes
        groups.append((where, identifiers, rows, indexes))

    for index, finding in enumerate(stored):
        if isinstance(finding.identity, PipAuditIdentity):
            add(finding.identity, [], [index])
    for observation in observed:
        if isinstance(observation.identity, PipAuditIdentity):
            add(observation.identity, [observation], [])
    for (file, package), identifiers, rows, indexes in groups:
        if rows:
            attributes = replace(
                rows[0].attributes,
                versions=tuple(sorted({v for row in rows for v in row.attributes.versions})),
                fix_versions=tuple(sorted({v for row in rows for v in row.attributes.fix_versions})),
            )
            identity = PipAuditIdentity(file, package, frozenset(identifiers))
            yield Match(Observation(identity, rows[0].severity, attributes), tuple(sorted(indexes)))


type _Affinity = tuple[bool, bool, bool, int, bool, bool]


def _affinity(seen: GitleaksIdentity, known: GitleaksIdentity, known_open: bool) -> _Affinity | None:
    """How strongly two leaks look like the same one, or `None` when they cannot be.

    The first commit goes first, then any other known commit. Between values of one first commit that the commits do not
    tell apart, the line in that commit decides: when one of them is excluded, the finding that closes is the one of the
    excluded line. A leak only of the files can move to the line of one that was excluded, so for it an open finding
    goes before the line. The line is not part of the identity. Between equals, a leak of the history is one that the
    history had seen: taking one only of the files would drop the need for its exclusion. A leak only of the files in
    this report is not in the history, so it is never one that the history has seen: that would hide a new leak behind
    one that leaves.
    """
    if (seen.rule, seen.file) != (known.rule, known.file) or (seen.files_only and not known.files_only):
        return None
    shared = len(seen.commits & known.commits)
    first = seen.first_commit == known.first_commit
    if not (first or shared):
        return None
    same_line = first and seen.origin_line == known.origin_line
    # Lines of the history never move: for its leaks this says nothing, and the line decides.
    open_first = known_open or not seen.files_only
    return first, seen.files_only == known.files_only, seen.commits == known.commits, shared, open_first, same_line


def _pair_gitleaks(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    leaks = [(o, o.identity) for o in observed if isinstance(o.identity, GitleaksIdentity)]
    known = [(i, s.identity, s.open) for i, s in enumerate(stored) if isinstance(s.identity, GitleaksIdentity)]
    candidates: list[tuple[_Affinity, bool, int, int, int]] = []
    for position, (_, leak) in enumerate(leaks):
        for index, identity, is_open in known:
            affinity = _affinity(leak, identity, is_open)
            if affinity:
                # Then an open one before a solved one, and the lowest numbers: the highest is the one that closes.
                candidates.append((affinity, is_open, -identity.number, -position, index))
    paired: dict[int, int] = {}
    taken: set[int] = set()
    for *_, negated_position, index in sorted(candidates, reverse=True):
        if -negated_position not in paired and index not in taken:
            paired[-negated_position] = index
            taken.add(index)
    for position, (observation, _) in enumerate(leaks):
        yield Match(observation, (paired[position],) if position in paired else ())


def with_free_key(identity: Identity, used: Callable[[FindingKey], bool]) -> Identity:
    """The identity of a new finding: a new leak takes the lowest number that no other finding of its commit has."""
    if not isinstance(identity, GitleaksIdentity):
        return identity
    number = 1
    while used(key_of(replace(identity, number=number))):
        number += 1
    return replace(identity, number=number)
