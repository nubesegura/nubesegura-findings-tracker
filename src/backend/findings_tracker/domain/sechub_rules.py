"""The history of the failures of Security Hub (design of spec 006, sections 3 and 5): the stored findings plus one
report give the changes. Pure: the dates and the new identifiers come as parameters, and nothing is ever deleted."""

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum

from findings_tracker.domain.sechub_report import (
    DetailReport,
    ListedReport,
    Reason,
    Row,
    RowState,
    SechubSeverity,
    clean,
)

DEADLINE_DAYS: Mapping[SechubSeverity, int] = {SechubSeverity.CRITICAL: 7, SechubSeverity.HIGH: 30}
# A report older than this is shown as old.
MAX_REPORT_AGE = timedelta(hours=26)


class Status(StrEnum):
    OPEN = "open"
    REOPENED = "reopened"
    SUPPRESSED = "suppressed"
    SOLVED = "solved"


class EventType(StrEnum):
    OPENED = "opened"
    REOPENED = "reopened"
    SUPPRESSED = "suppressed"
    SUPPRESSION_ENDED = "suppression_ended"
    NOT_EVALUATED = "not_evaluated"
    EVALUATED_AGAIN = "evaluated_again"
    SOLVED = "solved"


class Cause(StrEnum):
    COMPLIES = "complies"
    NOT_REPORTED = "not_reported"


class FailedSource(StrEnum):
    LIST = "list"
    REPORT = "report"


@dataclass(frozen=True)
class FailedReading:
    reason: Reason
    # The date of the report, or of the reading when the list failed.
    at: datetime
    # `None` when the list failed.
    run_id: str | None = None

    @property
    def source(self) -> FailedSource:
        return FailedSource.LIST if self.run_id is None else FailedSource.REPORT


@dataclass(frozen=True)
class SourceState:
    """What is kept about the source itself."""

    # Raised by every write of this state; every transaction of a reading checks it.
    version: int = 0
    # The report being written.
    pending: str | None = None
    # The mark: the last processed report.
    last_run_id: str | None = None
    last_report_at: datetime | None = None
    failure: FailedReading | None = None


@dataclass(frozen=True)
class Identity:
    """What makes two rows the same finding (2.8). The identifier of Security Hub is not part of it."""

    account_id: str
    region: str
    control_id: str
    resource_sha256: str

    def __str__(self) -> str:
        return f"1#{self.account_id}#{self.region}#{self.control_id}#{self.resource_sha256}"

    @property
    def control_key(self) -> tuple[str, str, str]:
        return self.account_id, self.region, self.control_id


def identity_of(row: Row) -> Identity:
    digest = hashlib.sha256(row.resource_id.encode()).hexdigest()
    return Identity(row.account_id, row.region, row.control_id, digest)


@dataclass(frozen=True)
class Finding:
    """The current state of one finding. Its texts are clean."""

    finding_id: str
    identity: Identity
    status: Status
    severity: SechubSeverity
    title: str
    account_name: str
    resource_id: str
    resource_type: str
    repo_name: str | None
    remediation_url: str | None
    # First observed by Security Hub.
    first_seen: datetime
    # The first report that showed it here; a reopening keeps it.
    opened_at: datetime
    # Opened or last reopened: the deadline and the days open count from here.
    open_since: datetime
    # The report that last wrote it.
    written_by: str
    # Calendar days of the suppressions that ended since `open_since`.
    paused: int = 0
    # Kept on a finding that was solved while suppressed: its days stop there.
    suppressed_since: datetime | None = None
    not_evaluated_since: datetime | None = None
    solved_at: datetime | None = None
    # Stored only for a solved or not evaluated finding; otherwise it is the date of the mark.
    last_seen: datetime | None = None

    @property
    def is_open(self) -> bool:
        return self.status in (Status.OPEN, Status.REOPENED)


@dataclass(frozen=True)
class Event:
    finding_id: str
    identity: Identity
    type: EventType
    at: datetime
    run_id: str
    # The place among the events that one report gave to this finding.
    number: int
    cause: Cause | None = None


@dataclass(frozen=True)
class Change:
    """One finding to write, with its events in one transaction. `previous` is `None` for a new one."""

    finding: Finding
    previous: Finding | None
    events: tuple[Event, ...]


def to_process(listed: Iterable[ListedReport], state: SourceState) -> tuple[ListedReport, ...]:
    """The listed reports later than the mark and not earlier than the pending one, oldest first."""
    later = (
        each
        for each in listed
        if (state.last_run_id is None or each.run_id > state.last_run_id)
        and (state.pending is None or each.run_id >= state.pending)
    )
    return tuple(sorted(later, key=lambda each: each.run_id))


def shown_failure(state: SourceState) -> FailedReading | None:
    """The failed reading behind "Scan failed", if it still applies: the list, or a report later than the mark."""
    failure = state.failure
    if failure is None or failure.run_id is None or state.last_run_id is None:
        return failure
    return failure if failure.run_id > state.last_run_id else None


def is_old(report_at: datetime, now: datetime) -> bool:
    return now - report_at > MAX_REPORT_AGE


def days_open(finding: Finding, now: datetime) -> int:
    """Calendar days (UTC), without the suppressed ones; they stop at a suppression and at the solution."""
    end = finding.suppressed_since or finding.solved_at or now
    return (end.date() - finding.open_since.date()).days - finding.paused


def days_left(finding: Finding, now: datetime) -> int | None:
    deadline = DEADLINE_DAYS.get(finding.severity)
    if deadline is None or finding.status is Status.SOLVED:
        return None
    return deadline - days_open(finding, now)


def is_overdue(finding: Finding, now: datetime) -> bool:
    left = days_left(finding, now)
    return finding.is_open and left is not None and left < 0


def _precedence(row: Row) -> tuple[int, int]:
    """Which of the rows of one identity counts: the lowest (A6)."""
    if row.state is RowState.FAILS:
        return int(row.suppressed), list(SechubSeverity).index(row.severity)
    return 2 if row.state is RowState.NOT_EVALUATED else 3, list(RowState).index(row.state)


def _one_row_each(rows: Iterable[Row]) -> dict[Identity, Row]:
    chosen: dict[Identity, Row] = {}
    for row in rows:
        identity = identity_of(row)
        if identity not in chosen or _precedence(row) < _precedence(chosen[identity]):
            chosen[identity] = row
    return chosen


def proven_controls(report: DetailReport) -> frozenset[tuple[str, str, str]]:
    """The account, Region and control of which the report proves a result, so that an absent resource is gone (2.5)."""
    rows: dict[tuple[str, str, str], list[Row]] = {}
    for row in report.rows:
        rows.setdefault((row.account_id, row.region, row.control_id), []).append(row)
    proven = set()
    for covered in report.coverage:
        # A control that left Security Hub proves nothing, whatever state its memory has.
        if covered.missing:
            continue
        key = covered.account_id, covered.region, covered.control_id
        state = covered.state
        of_key = rows.get(key, [])
        # The source leaves suppressed rows out of the state of a control: when all are, they say it.
        if state is RowState.NOT_EVALUATED and of_key and all(row.suppressed for row in of_key):
            state = min((row.state for row in of_key), key=list(RowState).index)
        if state is not RowState.NOT_EVALUATED:
            proven.add(key)
    return frozenset(proven)


class _Step:
    """The changes that one report makes to one finding."""

    def __init__(self, report: DetailReport, mark: datetime | None, previous: Finding) -> None:
        self.report = report
        self.mark = mark
        self.finding = previous
        self.events: list[Event] = []

    def event(self, type_: EventType, cause: Cause | None = None) -> None:
        finding = self.finding
        self.events.append(
            Event(
                finding.finding_id,
                finding.identity,
                type_,
                self.report.at,
                self.report.run_id,
                len(self.events) + 1,
                cause,
            )
        )

    def last_seen(self) -> datetime:
        """The last report that saw the finding, when this one does not."""
        since = self.finding.open_since
        return self.finding.last_seen or max(self.mark or since, since)

    def fails(self, row: Row) -> None:
        if self.finding.status is Status.SOLVED:
            self.finding = replace(
                self.finding,
                status=Status.REOPENED,
                open_since=self.report.at,
                paused=0,
                suppressed_since=None,
                solved_at=None,
                last_seen=None,
            )
            self.event(EventType.REOPENED)
        elif self.finding.not_evaluated_since is not None:
            self.event(EventType.EVALUATED_AGAIN)
        self.finding = replace(
            self.finding,
            severity=row.severity,
            title=clean(row.title),
            remediation_url=row.remediation_url,
            first_seen=min(self.finding.first_seen, row.first_seen),
            not_evaluated_since=None,
            last_seen=None,
        )
        since = self.finding.suppressed_since
        if row.suppressed and since is None:
            self.finding = replace(self.finding, status=Status.SUPPRESSED, suppressed_since=self.report.at)
            self.event(EventType.SUPPRESSED)
        elif not row.suppressed and since is not None:
            self.finding = replace(
                self.finding,
                status=Status.OPEN if self.finding.open_since == self.finding.opened_at else Status.REOPENED,
                paused=self.finding.paused + (self.report.at.date() - since.date()).days,
                suppressed_since=None,
            )
            self.event(EventType.SUPPRESSION_ENDED)

    def not_evaluated(self) -> None:
        if self.finding.status is Status.SOLVED or self.finding.not_evaluated_since is not None:
            return
        self.finding = replace(self.finding, not_evaluated_since=self.report.at, last_seen=self.last_seen())
        self.event(EventType.NOT_EVALUATED)

    def solved(self, cause: Cause) -> None:
        if self.finding.status is Status.SOLVED:
            return
        self.finding = replace(
            self.finding,
            status=Status.SOLVED,
            solved_at=self.report.at,
            not_evaluated_since=None,
            last_seen=self.last_seen(),
        )
        self.event(EventType.SOLVED, cause)


def _apply(step: _Step, row: Row) -> None:
    step.finding = replace(
        step.finding,
        account_name=clean(row.account_name),
        resource_type=clean(row.resource_type),
        repo_name=None if row.repo_name is None else clean(row.repo_name),
    )
    if row.state is RowState.FAILS:
        step.fails(row)
    elif row.state is RowState.NOT_EVALUATED:
        step.not_evaluated()
    else:
        step.solved(Cause.COMPLIES if row.state is RowState.COMPLIES else Cause.NOT_REPORTED)


def _open(report: DetailReport, identity: Identity, row: Row, finding_id: str) -> Change:
    finding = Finding(
        finding_id=finding_id,
        identity=identity,
        status=Status.OPEN,
        severity=row.severity,
        title=clean(row.title),
        account_name=clean(row.account_name),
        resource_id=clean(row.resource_id),
        resource_type=clean(row.resource_type),
        repo_name=None if row.repo_name is None else clean(row.repo_name),
        remediation_url=row.remediation_url,
        first_seen=row.first_seen,
        opened_at=report.at,
        open_since=report.at,
        written_by=report.run_id,
    )
    step = _Step(report, None, finding)
    step.event(EventType.OPENED)
    if row.suppressed:
        step.finding = replace(finding, status=Status.SUPPRESSED, suppressed_since=report.at)
        step.event(EventType.SUPPRESSED)
    return Change(step.finding, None, tuple(step.events))


def plan_findings(
    report: DetailReport,
    findings: Iterable[Finding],
    *,
    last_report_at: datetime | None,
    new_id: Callable[[], str],
) -> tuple[Change, ...]:
    """The changes of `report` to all the stored `findings`, solved ones included.

    `last_report_at` is the date of the mark. A finding that this same report already wrote is left as it is, so a
    reading that stopped half way can be done again. `new_id` gives the random identifier of each new finding.
    """
    rows = _one_row_each(report.rows)
    proven = proven_controls(report)
    stored = {finding.identity: finding for finding in findings}
    changes: list[Change] = []
    for identity, previous in stored.items():
        if previous.written_by == report.run_id:
            continue
        step = _Step(report, last_report_at, previous)
        if identity in rows:
            _apply(step, rows[identity])
        elif identity.control_key in proven:
            step.solved(Cause.NOT_REPORTED)
        else:
            step.not_evaluated()
        if step.finding != previous:
            written = replace(step.finding, written_by=report.run_id)
            changes.append(Change(written, previous, tuple(step.events)))
    new: Sequence[tuple[Identity, Row]] = [
        (identity, row) for identity, row in rows.items() if identity not in stored and row.state is RowState.FAILS
    ]
    changes.extend(_open(report, identity, row, new_id()) for identity, row in new)
    return tuple(changes)
