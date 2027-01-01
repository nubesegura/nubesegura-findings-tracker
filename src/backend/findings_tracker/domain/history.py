"""The rules of the history (design 4.2 and 4.3): the state of one stream (repository and tool) plus one scan gives the
changes. Pure: the date, the order and the new identifiers come as parameters, and nothing is ever deleted."""

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

from findings_tracker.domain.evidence import Evidence
from findings_tracker.domain.identity import (
    Attributes,
    EcrIdentity,
    FindingKey,
    Identity,
    Match,
    Numbers,
    Observation,
    PipAuditIdentity,
    Stored,
    accumulate,
    key_of,
    pair,
    with_free_key,
)
from findings_tracker.domain.report import FailureReason, ReportError, ScanOrder, Severity, Tool
from findings_tracker.domain.severity import of_vulnerability


class Status(StrEnum):
    OPEN = "open"
    REOPENED = "reopened"
    SOLVED = "solved"


class EventType(StrEnum):
    OPENED = "opened"
    REOPENED = "reopened"
    SOLVED = "solved"
    # Internal: the first scan that did not evaluate an open finding.
    NOT_EVALUATED = "not_evaluated"


class Cause(StrEnum):
    """Why a finding was solved, when it is not that a scan no longer reports it."""

    IMAGE_RETIRED = "image_retired"


class Outcome(StrEnum):
    PROCESSED = "processed"
    FAILED = "failed"
    LATE = "late"
    REPEATED = "repeated"


@dataclass(frozen=True)
class Image:
    """One image as a successful scan saw it."""

    name: str
    commit: str
    digest: str
    # When the registry scanned it.
    scanned_at: datetime


@dataclass(frozen=True)
class Finding:
    """The current state of one finding."""

    finding_id: str
    key: FindingKey
    identity: Identity
    status: Status
    severity: Severity | None
    attributes: Attributes
    # The first time it was ever seen; a reopening keeps it.
    opened_at: datetime
    opened_commit: str
    # Opened or last reopened: the deadline and the days open count from here (A6, A15).
    open_since: datetime
    solved_at: datetime | None = None
    solved_commit: str | None = None
    # Stored only for a solved or not evaluated finding; otherwise it is the last successful scan of the stream.
    last_seen: datetime | None = None
    # Of a solved finding of an image: the last image that had it. An open one shows that of its stream.
    solved_image: Image | None = None

    @property
    def is_open(self) -> bool:
        return self.status is not Status.SOLVED


@dataclass(frozen=True)
class Event:
    finding_id: str
    type: EventType
    order: ScanOrder
    at: datetime
    commit: str
    tool_version: str | None
    cause: Cause | None = None


@dataclass(frozen=True)
class Change:
    """One finding to write. `previous` is `None` for a new one; without `event` only its attributes changed."""

    finding: Finding
    previous: Finding | None
    event: Event | None


@dataclass(frozen=True)
class Scan:
    """One scan in the common format of every tool. With a `failure` it says nothing about any finding."""

    tool: Tool
    tool_version: str | None
    failure: FailureReason | None = None
    observations: tuple[Observation, ...] = ()
    evidence: Evidence | None = None
    # The images that the report lists.
    images: tuple[Image, ...] = ()


@dataclass(frozen=True)
class StreamState:
    last_order: ScanOrder | None = None
    last_success_at: datetime | None = None
    # The images of the last successful scan; a failed one keeps them.
    images: tuple[Image, ...] = ()


@dataclass(frozen=True)
class ScanRecord:
    order: ScanOrder
    at: datetime
    commit: str
    tool_version: str | None
    outcome: Outcome
    reason: FailureReason | None
    # Of a processed scan: the findings of the history that its report has, so two open ones that one row now joins
    # count two. Of a late scan, which is compared with nothing: the findings of its report alone. `None` for a failed
    # scan and for a record stored before the count was kept.
    findings_count: int | None = None


def late_record(scan: Scan, order: ScanOrder, at: datetime, commit: str) -> ScanRecord:
    """What is kept of a scan that arrives after a newer one."""
    count = None if scan.failure or scan.evidence is None else len(pair(scan.observations, ()))
    return ScanRecord(order, at, commit, scan.tool_version, Outcome.LATE, scan.failure, count)


@dataclass(frozen=True)
class Plan:
    outcome: Outcome
    # What to store; all three are `None` or empty for a repeated report.
    scan: ScanRecord | None
    # `None` when the mark of the stream does not move (late or repeated).
    stream: StreamState | None
    changes: tuple[Change, ...]
    # Open and reopened findings of the stream after the changes.
    open_by_severity: Mapping[Severity | None, int] = field(default_factory=dict)


def plan_scan(
    scan: Scan,
    *,
    stream: StreamState,
    findings: Sequence[Finding],
    order: ScanOrder,
    commit: str,
    at: datetime,
    new_id: Callable[[], str],
    vulnerability_severities: Mapping[str, Severity] = MappingProxyType({}),
) -> Plan:
    """The changes that `scan` makes to all the `findings` of its stream, solved ones included.

    `new_id` gives the random identifier of each new finding (design 7.3). `vulnerability_severities` is what the
    public database has answered so far; without an answer a finding keeps the severity that it had.
    """
    if stream.last_order is not None and order <= stream.last_order:
        if order == stream.last_order:
            return Plan(Outcome.REPEATED, None, None, (), _totals(findings))
        return Plan(Outcome.LATE, late_record(scan, order, at, commit), None, (), _totals(findings))

    def failed(reason: FailureReason) -> Plan:
        record = ScanRecord(order, at, commit, scan.tool_version, Outcome.FAILED, reason)
        return Plan(Outcome.FAILED, record, replace(stream, last_order=order), (), _totals(findings))

    if scan.failure is not None or scan.evidence is None:
        return failed(scan.failure or FailureReason.TOOL_ERROR)
    step = _Step(order, at, commit, scan.tool_version, stream, vulnerability_severities, scan.images)
    try:
        changes, count = _changes(step, scan.observations, scan.evidence, findings, new_id)
    except ReportError as error:
        # Too much to compare with what is stored: like any failed scan, it changes no finding.
        return failed(error.reason)
    after = {finding.key: finding for finding in findings} | {change.finding.key: change.finding for change in changes}
    record = ScanRecord(order, at, commit, scan.tool_version, Outcome.PROCESSED, None, count)
    return Plan(Outcome.PROCESSED, record, StreamState(order, at, scan.images), tuple(changes), _totals(after.values()))


@dataclass(frozen=True)
class _Step:
    """What every change of one successful scan shares."""

    order: ScanOrder
    at: datetime
    commit: str
    tool_version: str | None
    stream: StreamState
    answers: Mapping[str, Severity]
    # The images of this scan.
    images: tuple[Image, ...]

    def event(self, finding_id: str, type_: EventType, cause: Cause | None = None) -> Event:
        return Event(finding_id, type_, self.order, self.at, self.commit, self.tool_version, cause)

    def last_image(self, identity: Identity) -> Image | None:
        """The image of this finding as the scan before this one saw it."""
        if not isinstance(identity, EcrIdentity):
            return None
        return next((image for image in self.stream.images if image.name == identity.image), None)

    def cause(self, identity: Identity) -> Cause | None:
        if isinstance(identity, EcrIdentity) and all(image.name != identity.image for image in self.images):
            return Cause.IMAGE_RETIRED
        return None

    def severity(self, identity: Identity, otherwise: Severity | None) -> Severity | None:
        if isinstance(identity, PipAuditIdentity):
            return of_vulnerability(identity.identifiers, self.answers) or otherwise
        return otherwise

    def last_seen(self, finding: Finding) -> datetime:
        """The last scan that saw an open finding that this one does not have."""
        return finding.last_seen or self.stream.last_success_at or finding.open_since


def _changes(
    step: _Step,
    observations: Sequence[Observation],
    evidence: Evidence,
    findings: Sequence[Finding],
    new_id: Callable[[], str],
) -> tuple[list[Change], int]:
    """The changes, and how many findings of the history the report has."""
    changes: list[Change] = []
    count = 0
    present: set[int] = set()
    used = {finding.key for finding in findings}
    lowest: Numbers = {}
    for match in pair(observations, [Stored(finding.identity, finding.is_open) for finding in findings]):
        # Every open one of its stored findings stays; a new one, or one that reopens, is a single finding.
        count += max(1, sum(findings[index].is_open for index in match.stored))
        if not match.stored:
            opened = _open(step, match.observation, used, lowest, new_id())
            used.add(opened.finding.key)
            changes.append(opened)
            continue
        present.update(match.stored)
        changes.extend(_seen(step, match, [findings[index] for index in match.stored]))
    for index, finding in enumerate(findings):
        if index not in present and finding.is_open:
            change = _absent(step, finding, evidence.evaluates(finding.identity))
            if change:
                changes.append(change)
    return changes, count


def _open(step: _Step, observation: Observation, used: set[FindingKey], lowest: Numbers, finding_id: str) -> Change:
    identity = with_free_key(observation.identity, used.__contains__, lowest)
    finding = Finding(
        finding_id=finding_id,
        key=key_of(identity),
        identity=identity,
        status=Status.OPEN,
        severity=step.severity(identity, observation.severity),
        attributes=observation.attributes,
        opened_at=step.at,
        opened_commit=step.commit,
        open_since=step.at,
    )
    return Change(finding, None, step.event(finding_id, EventType.OPENED))


def _seen(step: _Step, match: Match, stored: list[Finding]) -> list[Change]:
    """The findings of the report that are already stored. When several stored ones are this vulnerability, the open
    ones stay; only if all are solved does one reopen, the oldest."""
    open_ones = [finding for finding in stored if finding.is_open]
    targets = open_ones or [min(stored, key=lambda finding: (finding.opened_at, finding.key))]
    changes: list[Change] = []
    for previous in targets:
        identity = accumulate(previous.identity, match.observation.identity)
        kept = previous.severity if isinstance(identity, PipAuditIdentity) else match.observation.severity
        finding = replace(
            previous,
            identity=identity,
            severity=step.severity(identity, kept),
            attributes=match.observation.attributes,
            last_seen=None,
        )
        event = None
        if not previous.is_open:
            finding = replace(
                finding,
                status=Status.REOPENED,
                open_since=step.at,
                solved_at=None,
                solved_commit=None,
                solved_image=None,
            )
            event = step.event(finding.finding_id, EventType.REOPENED)
        if finding != previous:
            changes.append(Change(finding, previous, event))
    return changes


def _absent(step: _Step, previous: Finding, evaluated: bool) -> Change | None:
    """An open finding that the report does not have."""
    severity = step.severity(previous.identity, previous.severity)
    if evaluated:
        finding = replace(
            previous,
            status=Status.SOLVED,
            severity=severity,
            solved_at=step.at,
            solved_commit=step.commit,
            last_seen=step.last_seen(previous),
            solved_image=step.last_image(previous.identity),
        )
        solved = step.event(finding.finding_id, EventType.SOLVED, step.cause(previous.identity))
        return Change(finding, previous, solved)
    finding = replace(previous, severity=severity, last_seen=step.last_seen(previous))
    if previous.last_seen is None:
        return Change(finding, previous, step.event(finding.finding_id, EventType.NOT_EVALUATED))
    return Change(finding, previous, None) if finding != previous else None


def _totals(findings: Iterable[Finding]) -> Mapping[Severity | None, int]:
    return Counter(finding.severity for finding in findings if finding.is_open)
