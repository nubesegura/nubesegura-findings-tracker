"""One stored exception or mark (design 2.1) and what its life adds to the history of a finding (criterion 2.4)."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from enum import StrEnum

from findings_tracker.domain.coverage import (
    CheckovMark,
    CheckovScope,
    Entry,
    Match,
    PipAuditMark,
    Result,
    SoftwareScope,
)
from findings_tracker.domain.report import Tool


class RecordType(StrEnum):
    CHECKOV = "checkov"
    SOFTWARE = "software"
    FALSE_POSITIVE = "false_positive"
    REVOKED = "revoked"

    @property
    def result(self) -> Result:
        return Result(self.value) if self.value in Result else Result.ACCEPTED


class RecordState(StrEnum):
    IN_FORCE = "in_force"
    EXPIRED = "expired"
    WITHDRAWN = "withdrawn"
    UNDONE = "undone"
    # Only a hook: the hooks ignore it, or cannot read it.
    NOT_VALID = "not_valid"


class Action(StrEnum):
    REGISTER = "register"
    CHANGE = "change"
    WITHDRAW = "withdraw"
    MARK = "mark"
    UNDO = "undo"


@dataclass(frozen=True)
class Revision:
    """One item of `changes`: what was done, when, and the last day that it left."""

    at: datetime
    action: Action
    last_day: date | None


@dataclass(frozen=True)
class ExceptionRecord:
    id: str
    # The sort key: `<repository_id>#<type>#<digest>#<nnnn>`.
    key: str
    repository_id: int
    type: RecordType
    scope: Match
    reason: str
    created_at: datetime
    created_by: str
    version: int = 1
    # The last day (UTC) of an exception; a mark has none.
    last_day: date | None = None
    updated_at: datetime | None = None
    updated_by: str | None = None
    # Withdrawn or undone by a person.
    ended_at: datetime | None = None
    ended_by: str | None = None
    changes: tuple[Revision, ...] = ()

    @property
    def tool(self) -> Tool:
        if isinstance(self.scope, CheckovScope | CheckovMark):
            return Tool.CHECKOV
        if isinstance(self.scope, SoftwareScope | PipAuditMark):
            return Tool.PIP_AUDIT
        return Tool.GITLEAKS

    @property
    def entry(self) -> Entry:
        return Entry(
            self.repository_id,
            self.type.result,
            self.scope,
            self.last_day,
            self.created_at.date(),
            self.ended_at.date() if self.ended_at else None,
            self.id,
        )

    def state(self, today: date) -> RecordState:
        if self.ended_at:
            mark = self.type.result is not Result.ACCEPTED
            return RecordState.UNDONE if mark else RecordState.WITHDRAWN
        return RecordState.IN_FORCE if self.entry.in_force(today) else RecordState.EXPIRED


class CoverEventType(StrEnum):
    ACCEPTED = "accepted"
    DATE_CHANGED = "date_changed"
    EXPIRED = "expired"
    WITHDRAWN = "withdrawn"
    FALSE_POSITIVE = "false_positive"
    REVOKED = "revoked"
    UNDONE = "undone"
    # The place of the finding got more results than the mark counted.
    COUNT_EXCEEDED = "count_exceeded"


@dataclass(frozen=True)
class CoverEvent:
    type: CoverEventType
    at: datetime
    # The last day that the event gives, for an acceptance and a change of date.
    until: date | None = None


@dataclass(frozen=True)
class Naming:
    """An exception or mark that names a finding today, or named it before."""

    record: ExceptionRecord
    # Since when the place of the finding has more results than its count.
    exceeded: datetime | None = None

    @property
    def entry(self) -> Entry:
        """For the days that it paused: nothing after its place was exceeded."""
        entry = self.record.entry
        if self.exceeded is None:
            return entry
        day = self.exceeded.date()
        return replace(entry, ended=min(entry.ended, day) if entry.ended else day)


@dataclass(frozen=True)
class _Span:
    """What one record covers of one open period; without `end` it still goes on."""

    record: ExceptionRecord
    start: datetime
    end: datetime | None
    ended_as: CoverEventType

    def covers(self, moment: datetime) -> bool:
        return self.start <= moment and (self.end is None or self.end > moment)


def _span(naming: Naming, opened: datetime, closed: datetime) -> _Span | None:
    """`None` when the record covered nothing between `opened` and `closed`."""
    record = naming.record
    mark = record.type.result is not Result.ACCEPTED
    end, ended_as = record.ended_at, CoverEventType.UNDONE if mark else CoverEventType.WITHDRAWN
    if end is None and record.last_day:
        end = datetime.combine(record.last_day + timedelta(days=1), time(), UTC)
        ended_as = CoverEventType.EXPIRED
    if naming.exceeded and (end is None or naming.exceeded < end):
        end, ended_as = naming.exceeded, CoverEventType.COUNT_EXCEEDED
    start = max(record.created_at, opened)
    if start > closed or (end and end <= start):
        return None
    return _Span(record, start, end, ended_as)


def _events(span: _Span, closed: datetime) -> list[CoverEvent]:
    """The start of one span and its changes of date."""
    record = span.record
    revisions = sorted(record.changes, key=lambda each: each.at)
    last_day = revisions[0].last_day if revisions else record.last_day
    for revision in revisions:
        if revision.at <= span.start and revision.action is Action.CHANGE:
            last_day = revision.last_day
    accepted = record.type.result is Result.ACCEPTED
    first = CoverEventType.ACCEPTED if accepted else CoverEventType(record.type.value)
    events = [CoverEvent(first, span.start, last_day)]
    for revision in revisions:
        within = span.start < revision.at <= closed and (span.end is None or revision.at < span.end)
        if revision.action is Action.CHANGE and within and revision.last_day != last_day:
            last_day = revision.last_day
            events.append(CoverEvent(CoverEventType.DATE_CHANGED, revision.at, last_day))
    return events


def cover_events(namings: Sequence[Naming], periods: Sequence[tuple[datetime, datetime]]) -> list[CoverEvent]:
    """What the exceptions and marks of a finding add to its history, in each of the `periods` in which it was open
    (from its opening until it was solved, or now). One that ends opens nothing while another still covers."""
    events: list[CoverEvent] = []
    for opened, closed in periods:
        spans = [span for naming in namings if (span := _span(naming, opened, closed))]
        ends: dict[datetime, CoverEvent] = {}
        for span in spans:
            events += _events(span, closed)
            end = span.end
            if end and end <= closed and not any(other.covers(end) for other in spans):
                ends[end] = CoverEvent(span.ended_as, end)
        events += ends.values()
    return events
