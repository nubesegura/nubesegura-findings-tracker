"""What an exception or a mark covers (design 2.3). The portal and the comparison of a scan both decide with this
module, on the identities that `adapters.tools` gives. Pure: the present day comes as a parameter."""

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, fields
from datetime import date, datetime, timedelta
from enum import StrEnum

from findings_tracker.domain.identity import (
    CheckovIdentity,
    EcrIdentity,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
)

ANY_BRANCH = "*"


class Result(StrEnum):
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"
    REVOKED = "revoked"


@dataclass(frozen=True)
class CheckovScope:
    rule: str
    branch: str
    # `None` covers every resource.
    resource: str | None


@dataclass(frozen=True)
class SoftwareScope:
    # Normalized (`identity.package_name`).
    package: str
    identifiers: frozenset[str]


@dataclass(frozen=True)
class CheckovMark:
    rule: str
    file: str
    resource: str
    # Results at this place when it was marked.
    count: int


@dataclass(frozen=True)
class PipAuditMark:
    file: str
    package: str
    identifiers: frozenset[str]


@dataclass(frozen=True)
class GitleaksMark:
    rule: str
    file: str
    # The first commit of the leak and its line in that commit.
    commit: str
    line: int
    count: int


type Match = CheckovScope | SoftwareScope | CheckovMark | PipAuditMark | GitleaksMark

_ACCEPTED: tuple[type[Match], ...] = (CheckovScope, SoftwareScope)
_MARKS: tuple[type[Match], ...] = (CheckovMark, PipAuditMark, GitleaksMark)


def values_of(match: Match) -> dict[str, object]:
    """The JSON object of a match: the `scope` of an entry and the `match` of an answer to a pipeline."""
    return {name: sorted(value) if isinstance(value, frozenset) else value for name, value in asdict(match).items()}


def _value(name: str, value: object) -> object:
    if name == "identifiers":
        if isinstance(value, list) and value and all(isinstance(each, str) for each in value):
            return frozenset(value)
    elif name in ("line", "count"):
        # DynamoDB gives its numbers as decimals.
        if not isinstance(value, bool | str | None) and value == int(value):  # type: ignore[call-overload]
            return int(value)  # type: ignore[call-overload]
    elif isinstance(value, str) or (name == "resource" and value is None):
        return value
    raise ValueError(name)


def match_of(result: Result, values: Mapping[str, object]) -> Match:
    """The match with exactly these keys that can give `result`. Raise `ValueError` for anything else."""
    kinds = _ACCEPTED if result is Result.ACCEPTED else _MARKS if result is Result.FALSE_POSITIVE else (GitleaksMark,)
    for kind in kinds:
        names = [field.name for field in fields(kind)]
        # A Checkov scope and a Checkov mark differ only in their keys.
        if set(names) == set(values):
            return kind(**{name: _value(name, values[name]) for name in names})  # type: ignore[arg-type]
    raise ValueError("match")


@dataclass(frozen=True)
class Entry:
    """One exception or mark, as far as covering goes."""

    repository_id: int
    result: Result
    match: Match
    # The last day (UTC) of an exception; a mark has none.
    last_day: date | None = None
    # The day of the registration and the day on which a person ended it (withdrawn or undone).
    registered: date = date.min
    ended: date | None = None
    id: str = ""

    def in_force(self, today: date) -> bool:
        if self.ended is not None:
            return False
        if self.last_day is None:
            return self.result is not Result.ACCEPTED
        return self.last_day >= today


def _covers(match: Match, identity: Identity, branch: str) -> bool:
    match match, identity:
        case CheckovScope(), CheckovIdentity():
            return (
                match.rule == identity.rule
                and match.branch in (ANY_BRANCH, branch)
                and match.resource in (None, identity.resource)
            )
        case CheckovMark(), CheckovIdentity():
            return (match.rule, match.file, match.resource) == (identity.rule, identity.file, identity.resource)
        case SoftwareScope(), PipAuditIdentity():
            return match.package == identity.package and bool(match.identifiers & identity.identifiers)
        case PipAuditMark(), PipAuditIdentity():
            return (match.file, match.package) == (identity.file, identity.package) and bool(
                match.identifiers & identity.identifiers
            )
        case GitleaksMark(), GitleaksIdentity():
            return (match.rule, match.file, match.commit, match.line) == _place(identity)
    return False


def _place(identity: Identity) -> tuple[object, ...]:
    """Where a result is, for the marks that count the results of one place."""
    match identity:
        case CheckovIdentity():
            return identity.rule, identity.file, identity.resource
        case GitleaksIdentity():
            return identity.rule, identity.file, identity.first_commit, identity.origin_line
        case PipAuditIdentity():
            return identity.file, identity.package
        case EcrIdentity():
            # Each image finding is its own place: nothing counts several together.
            return "ecr", identity.image, identity.package, identity.vulnerability


def results_at(identity: Identity, identities: Sequence[Identity]) -> list[int]:
    """The positions in `identities` of the results at the place of `identity`, which a mark counts together."""
    place = _place(identity)
    return [position for position, other in enumerate(identities) if _place(other) == place]


def dates_at_places(identities: Sequence[Identity], dates: Sequence[datetime]) -> list[list[datetime]]:
    """For each identity, the dates of all the results at its place (`results_at`), oldest first. The places are
    grouped once for all the identities, and those of one place share the list."""
    places = [_place(identity) for identity in identities]
    grouped: dict[tuple[object, ...], list[datetime]] = {}
    for place, each in zip(places, dates, strict=True):
        grouped.setdefault(place, []).append(each)
    for at_place in grouped.values():
        at_place.sort()
    return [grouped[place] for place in places]


def matching(
    entries: Iterable[Entry],
    identities: Sequence[Identity],
    *,
    repository_id: int,
    branch: str,
    counted: bool = True,
) -> list[list[Entry]]:
    """For each identity, the entries that name it, whatever their dates.

    `identities` are all the results of one scan of one repository (in the portal, all its active findings): a mark
    with a count covers nothing when its place has more results than that. With `counted` false that limit is left
    out: what names a finding today or named it before, for its history; never what covers it.
    """
    own = [entry for entry in entries if entry.repository_id == repository_id]
    places = Counter(map(_place, identities))

    def names(entry: Entry, identity: Identity) -> bool:
        limit = entry.match.count if counted and isinstance(entry.match, CheckovMark | GitleaksMark) else None
        return _covers(entry.match, identity, branch) and (limit is None or places[_place(identity)] <= limit)

    return [[entry for entry in own if names(entry, identity)] for identity in identities]


def chosen(entries: Iterable[Entry], today: date) -> Entry | None:
    """The one that covers today: a mark goes before an exception, and of several exceptions the latest date."""
    return max(
        (entry for entry in entries if entry.in_force(today)),
        key=lambda entry: (
            entry.result is not Result.ACCEPTED,
            entry.result is Result.REVOKED,
            entry.last_day or date.max,
            entry.id,
        ),
        default=None,
    )


def covering(
    entries: Iterable[Entry], identities: Sequence[Identity], *, repository_id: int, branch: str, today: date
) -> list[Entry | None]:
    """For each identity (see `matching`), what covers it today, or `None` when it stays open."""
    found = matching(entries, identities, repository_id=repository_id, branch=branch)
    return [chosen(each, today) for each in found]


def days_used(entries: Iterable[Entry], open_since: date, today: date) -> int:
    """The days of a deadline that have run: those of `[open_since, today)` that no entry covered. `entries` are those
    that name the finding (`matching`)."""
    ranges: list[tuple[date, date]] = []
    for entry in entries:
        last = date.max if entry.last_day is None else entry.last_day + timedelta(days=1)
        ranges.append((max(entry.registered, open_since), min(last, entry.ended or date.max, today)))
    covered, reached = 0, open_since
    for start, end in sorted(ranges):
        start = max(start, reached)
        if end > start:
            covered, reached = covered + (end - start).days, end
    return (today - open_since).days - covered
