"""The identity of a finding for each tool (design 4.6), versioned and never with the line, and how the findings of a
report are paired with the stored ones."""

import hashlib
import heapq
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace

from findings_tracker.domain.report import FailureReason, ReportError, Severity

IDENTITY_VERSION = 1
# What pairing the leaks of one report may compare. Leaks that did not change are paired without comparing, and the
# others only with those of their rule and file that share a commit: each such pair counts once, so about 700 values of
# one file that share commits and changed since the last scan reach it.
MAX_COMPARISONS = 1_000_000
# What finding those pairs may cost: a pair is met again in every commit that its two leaks share.
MAX_SHARED_COMMITS = 100_000_000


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


@dataclass(frozen=True)
class EcrIdentity:
    image: str
    # The empty text when the registry names no package.
    package: str
    # Not called `identifiers`: nothing of an image is asked to the public database.
    vulnerability: str


type Identity = CheckovIdentity | PipAuditIdentity | GitleaksIdentity | EcrIdentity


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
        case EcrIdentity():
            parts = ["ecr", identity.image, identity.package, identity.vulnerability]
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
    return [
        *_pair_checkov(observed, stored),
        *_pair_pip_audit(observed, stored),
        *_pair_gitleaks(observed, stored),
        *_pair_ecr(observed, stored),
    ]


def _pair_ecr(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    known = {s.identity: index for index, s in enumerate(stored) if isinstance(s.identity, EcrIdentity)}
    for observation in observed:
        if isinstance(observation.identity, EcrIdentity):
            index = known.get(observation.identity)
            yield Match(observation, () if index is None else (index,))


def _pair_checkov(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    known = {s.identity: index for index, s in enumerate(stored) if isinstance(s.identity, CheckovIdentity)}
    for observation in observed:
        if isinstance(observation.identity, CheckovIdentity):
            index = known.get(observation.identity)
            yield Match(observation, () if index is None else (index,))


@dataclass
class _Vulnerability:
    """The rows and stored findings of one file and package that are one vulnerability."""

    number: int
    # The `number` of the last addition that changed it.
    changed: int
    where: tuple[str, str]
    identifiers: set[str]
    rows: list[Observation]
    indexes: list[int]
    # The row that gives the severity and the attributes: a row of the group changed last goes before a new one.
    first: Observation | None


def _pair_pip_audit(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    """Rows and stored findings of one package of one file that share any identifier are one vulnerability."""
    # In the order of their last change, which is the order of the matches.
    groups: dict[int, _Vulnerability] = {}
    owner: dict[tuple[tuple[str, str], str], int] = {}

    def add(number: int, identity: PipAuditIdentity, rows: list[Observation], indexes: list[int]) -> None:
        where = (identity.file, identity.package)
        joined = {owner[where, each] for each in identity.identifiers if (where, each) in owner}
        parts = [groups.pop(each) for each in joined]
        earlier = max((part for part in parts if part.first), key=lambda part: part.changed, default=None)
        first = earlier.first if earlier else next(iter(rows), None)
        parts.append(_Vulnerability(number, number, where, set(identity.identifiers), rows, indexes, first))
        # The others go into the largest: a long chain of aliases is not copied again at every row.
        group = max(parts, key=lambda part: len(part.identifiers))
        for part in parts:
            if part is not group:
                group.identifiers |= part.identifiers
                group.rows += part.rows
                group.indexes += part.indexes
                owner.update(((where, each), group.number) for each in part.identifiers)
        group.changed, group.first = number, first
        owner.update(((where, each), group.number) for each in identity.identifiers)
        groups[group.number] = group

    for index, finding in enumerate(stored):
        if isinstance(finding.identity, PipAuditIdentity):
            add(index, finding.identity, [], [index])
    for position, observation in enumerate(observed):
        if isinstance(observation.identity, PipAuditIdentity):
            add(len(stored) + position, observation.identity, [observation], [])
    for group in groups.values():
        if first := group.first:
            attributes = replace(
                first.attributes,
                versions=tuple(sorted({v for row in group.rows for v in row.attributes.versions})),
                fix_versions=tuple(sorted({v for row in group.rows for v in row.attributes.fix_versions})),
            )
            identity = PipAuditIdentity(*group.where, frozenset(group.identifiers))
            yield Match(Observation(identity, first.severity, attributes), tuple(sorted(group.indexes)))


# Same first commit, same kind of scan, same commits, and how many commits are shared.
type _Affinity = tuple[bool, bool, bool, int]


@dataclass(frozen=True, slots=True)
class _Alike:
    """Everything of a leak that the affinity of two looks at, but the line and the state."""

    rule: str
    file: str
    first_commit: str
    files_only: bool
    commits: frozenset[str]


def _alike(leak: GitleaksIdentity) -> _Alike:
    return _Alike(leak.rule, leak.file, leak.first_commit, leak.files_only, leak.commits)


def _affinity(seen: _Alike, known: _Alike) -> _Affinity | None:
    """How strongly two leaks of one rule and file look like the same one, or `None` when they cannot be.

    The first commit goes first, then any other known commit. A leak of the history is one that the history had seen:
    taking one only of the files would drop the need for its exclusion. A leak only of the files in this report is not
    in the history, so it is never one that the history has seen: that would hide a new leak behind one that leaves.
    """
    if seen.files_only and not known.files_only:
        return None
    shared = len(seen.commits & known.commits)
    first = seen.first_commit == known.first_commit
    if not (first or shared):
        return None
    return first, seen.files_only == known.files_only, seen.commits == known.commits, shared


@dataclass(frozen=True, slots=True)
class _Block:
    """Seen and stored leaks of which every two have the same affinity. Both lists have the best one at the end, and
    other blocks can have the same lists."""

    affinity: _Affinity
    same_line: bool
    seen_files_only: bool
    seen: list[int]
    known: list[int]


class _Leaks:
    """The leaks of the report and the stored ones, paired from the strongest affinity down.

    Comparing every one with every one would not end in time with thousands of leaks in one file. They are compared by
    groups that look alike, and each pair is the best one of a heap of blocks. The result is that of sorting all pairs.
    Reports that would still need more than `MAX_COMPARISONS` are refused as too large.
    """

    def __init__(self, seen: Sequence[GitleaksIdentity], stored: Sequence[Stored]) -> None:
        self.seen = seen
        self.known = {
            index: (each.identity, each.open)
            for index, each in enumerate(stored)
            if isinstance(each.identity, GitleaksIdentity)
        }
        # The stored index of each paired leak of the report, by its position, and the stored ones already taken.
        self.paired: dict[int, int] = {}
        self.taken: set[int] = set()
        self.room = MAX_COMPARISONS
        self.shared_room = MAX_SHARED_COMMITS

    def _spend(self, comparisons: int, shared: int = 0) -> None:
        self.room -= comparisons
        self.shared_room -= shared
        if self.room < 0 or self.shared_room < 0:
            raise ReportError(FailureReason.TOO_LARGE, "findings")

    def pair(self) -> dict[int, int]:
        # Those that did not change go first: no other pair is as strong, and finding them compares no groups.
        seen, known = self._groups()
        self._match((group, group) for group in seen if group in known)
        seen, known = self._groups()
        by_commit: defaultdict[tuple[str, str, str], set[_Alike]] = defaultdict(set)
        for group in known:
            for commit in group.commits | {group.first_commit}:
                by_commit[group.rule, group.file, commit].add(group)

        def sharing() -> Iterator[tuple[_Alike, _Alike]]:
            for group in seen:
                others: set[_Alike] = set()
                for commit in group.commits | {group.first_commit}:
                    alike = by_commit.get((group.rule, group.file, commit), set())
                    self._spend(0, len(alike))
                    others |= alike
                self._spend(len(others))
                yield from ((group, other) for other in others)

        self._match(sharing())
        return self.paired

    def _groups(self) -> tuple[dict[_Alike, list[int]], dict[_Alike, list[int]]]:
        """Those not paired yet. In the stored ones, an open one goes before a solved one, and then the lowest number:
        the highest is the one that closes."""
        seen: dict[_Alike, list[int]] = {}
        for position in reversed(range(len(self.seen))):
            if position not in self.paired:
                seen.setdefault(_alike(self.seen[position]), []).append(position)
        known: dict[_Alike, list[int]] = {}
        for index in sorted(self.known, key=lambda i: (self.known[i][1], -self.known[i][0].number, i)):
            if index not in self.taken:
                known.setdefault(_alike(self.known[index][0]), []).append(index)
        return seen, known

    def _match(self, candidates: Iterable[tuple[_Alike, _Alike]]) -> None:
        seen, known = self._groups()
        lines: dict[_Alike, tuple[dict[int, list[int]], dict[int, list[int]]]] = {}
        blocks: list[_Block] = []

        def by_line(group: _Alike) -> tuple[dict[int, list[int]], dict[int, list[int]]]:
            if group not in lines:
                found: tuple[dict[int, list[int]], dict[int, list[int]]] = ({}, {})
                for position in seen.get(group, []):
                    found[0].setdefault(self.seen[position].origin_line, []).append(position)
                for index in known.get(group, []):
                    found[1].setdefault(self.known[index][0].origin_line, []).append(index)
                lines[group] = found
            return lines[group]

        for group, other in candidates:
            affinity = _affinity(group, other)
            if not affinity:
                continue
            blocks.append(_Block(affinity, False, group.files_only, seen[group], known[other]))
            # Between values of one first commit, the line in that commit also counts.
            if affinity[0]:
                seen_lines, known_lines = by_line(group)[0], by_line(other)[1]
                self._spend(min(len(seen_lines), len(known_lines)))
                blocks += [
                    _Block(affinity, True, group.files_only, seen_lines[line], known_lines[line])
                    for line in seen_lines.keys() & known_lines.keys()
                ]
        heap = [(rank, number) for number, block in enumerate(blocks) if (rank := self._rank(block))]
        heapq.heapify(heap)
        while heap:
            self._spend(1)
            rank, number = heapq.heappop(heap)
            block = blocks[number]
            now = self._rank(block)
            # A rank only gets worse when others are paired: an old one goes back to its place.
            if now == rank:
                position, index = block.seen[-1], block.known[-1]
                self.paired[position] = index
                self.taken.add(index)
                now = self._rank(block)
            if now:
                heapq.heappush(heap, (now, number))

    def _rank(self, block: _Block) -> tuple[int, ...] | None:
        """The place of the best pair left in a block, the lowest first; `None` when nothing is left.

        Between values of one first commit that the commits do not tell apart, the line in that commit decides: when
        one of them is excluded, the finding that closes is the one of the excluded line. A leak only of the files can
        move to the line of one that was excluded, so for it an open finding goes before the line. The line is not part
        of the identity.
        """
        while block.seen and block.seen[-1] in self.paired:
            block.seen.pop()
        while block.known and block.known[-1] in self.taken:
            block.known.pop()
        if not (block.seen and block.known):
            return None
        position, index = block.seen[-1], block.known[-1]
        identity, is_open = self.known[index]
        # Lines of the history never move: for its leaks this says nothing, and the line decides.
        open_first = is_open or not block.seen_files_only
        order = (*block.affinity, open_first, block.same_line, is_open, -identity.number, -position, index)
        return tuple(-int(each) for each in order)


def _pair_gitleaks(observed: Sequence[Observation], stored: Sequence[Stored]) -> Iterator[Match]:
    leaks = [(o, o.identity) for o in observed if isinstance(o.identity, GitleaksIdentity)]
    paired = _Leaks([identity for _, identity in leaks], stored).pair()
    for position, (observation, _) in enumerate(leaks):
        yield Match(observation, (paired[position],) if position in paired else ())


# The lowest number that may still be free for a rule, file and first commit.
type Numbers = dict[tuple[str, str, str], int]


def with_free_key(identity: Identity, used: Callable[[FindingKey], bool], lowest: Numbers) -> Identity:
    """The identity of a new finding: a new leak takes the lowest number that no other finding of its commit has.

    `lowest` is kept by the caller while keys are only added, so that thousands of leaks of one commit do not try every
    number again.
    """
    if not isinstance(identity, GitleaksIdentity):
        return identity
    where = (identity.rule, identity.file, identity.first_commit)
    number = lowest.get(where, 1)
    while used(key_of(replace(identity, number=number))):
        number += 1
    lowest[where] = number
    return replace(identity, number=number)
