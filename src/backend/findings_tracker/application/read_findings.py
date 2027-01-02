"""The findings, the history of one finding and the scans received, as the portal shows them (design 4.5, criteria
2.7 and 4.1 to 4.6, assumptions A6, A7 and A14 to A16).

Only the streams of registered repositories are shown, as in the list of repositories. Filters are applied here; the
days open, what covers a finding, its deadline and the last date seen are calculated when read (design 2.3).
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import Protocol

from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_report import Availability, InvalidParameterError, NotFoundError, availability
from findings_tracker.domain import coverage
from findings_tracker.domain.coverage import CheckovMark, GitleaksMark, Result
from findings_tracker.domain.exception_record import (
    CoverEvent,
    ExceptionRecord,
    Naming,
    RecordType,
    cover_events,
)
from findings_tracker.domain.history import Event, EventType, Finding, Image, ScanRecord, Status
from findings_tracker.domain.identity import EcrIdentity, PipAuditIdentity
from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import Severity, Tool

PAGE_SIZE = 200
# A finding without severity, or with another one, has no deadline (4.6, A7).
DEADLINE_DAYS: Mapping[Severity | None, int] = {Severity.CRITICAL: 7, Severity.HIGH: 30}


@dataclass(frozen=True)
class Listed:
    """A finding with its place in the list: the most severe first and then the oldest."""

    position: str
    stream: Stream
    finding: Finding


@dataclass(frozen=True)
class History:
    stream: Stream
    # The current state; after a change of identity, that of the finding that took its place.
    finding: Finding
    events: Sequence[Event]


@dataclass(frozen=True)
class ReceivedScan:
    """A scan with its place in the list, newest first."""

    position: str
    stream: Stream
    scan: ScanRecord


class Findings(Protocol):
    """Every method raises StoreUnavailableError when the history cannot be read."""

    def records(self) -> Mapping[Stream, StreamRecord]: ...

    def listed(self, *, solved: bool) -> Iterable[Listed]:
        """The open and reopened findings, or the solved ones, in the order of the list."""

    def history(self, finding_id: str) -> History | None: ...

    def received(self, before: str | None) -> Iterable[ReceivedScan]:
        """The scans after the position `before`, newest first."""


class Exceptions(Protocol):
    def all(self) -> Sequence[ExceptionRecord]:
        """Every exception and mark. Raise StoreUnavailableError when they cannot be read."""


@dataclass(frozen=True)
class Filters:
    """Every condition that is given has to be met. Without a state: the open and reopened ones (A14)."""

    repository_id: int | None = None
    tool: Tool | None = None
    severity: Severity | None = None
    # "No severity" is asked for on its own, since `severity=None` asks for nothing.
    without_severity: bool = False
    status: Status | None = None
    # Accepted, false positive or revoked: the active findings that are covered so.
    covered: Result | None = None


@dataclass(frozen=True)
class Cover:
    """The exception or mark that covers a finding today."""

    id: str
    type: RecordType
    until: date | None


@dataclass(frozen=True)
class ShownFinding:
    repository_id: int
    # `None` for a private repository without a configured name.
    repository: str | None
    tool: Tool
    finding: Finding
    days_open: int
    overdue: bool
    cover: Cover | None = None
    # The days of the deadline that remain, negative when overdue; `None` without a deadline or once solved.
    days_left: int | None = None


@dataclass(frozen=True)
class Assessed:
    """An active finding with the identifiers of every exception and mark that names it, whatever their dates."""

    shown: ShownFinding
    position: str
    names: frozenset[str]


@dataclass(frozen=True)
class FindingPage:
    at: datetime
    # Every finding that meets the filters, also those of other pages.
    total: int
    findings: Sequence[ShownFinding]
    # The place of each one, so that the answer can close the page before its end.
    positions: Sequence[str]
    next: str | None


@dataclass(frozen=True)
class FindingDetail:
    shown: ShownFinding
    last_seen: datetime
    events: Sequence[Event | CoverEvent]
    # The results that a mark of it would cover, itself included; `None` once solved.
    count: int | None = None
    # Of a finding of an image: the one of the last scan while open, the last that had it once solved.
    image: Image | None = None


@dataclass(frozen=True)
class ShownScan:
    repository_id: int
    repository: str | None
    tool: Tool
    scan: ScanRecord
    report: Availability


@dataclass(frozen=True)
class ScanPage:
    scans: Sequence[ShownScan]
    next: str | None


class ReadFindings:
    def __init__(
        self,
        registry: Registry,
        findings: Findings,
        exceptions: Exceptions,
        private_names: Mapping[int, str],
        clock: Callable[[], datetime],
    ) -> None:
        """`clock` gives the current time in UTC."""
        self._findings = findings
        self._exceptions = exceptions
        self._private_names = private_names
        self._clock = clock
        self._repositories = {each.stream_key: each for each in registry.repositories}

    def page(self, filters: Filters, after: str | None = None) -> FindingPage:
        self._check_repository(filters.repository_id)
        now = self._clock()
        records = self._exceptions.all()
        if filters.status is Status.SOLVED:
            rows = [
                (self._shown(each.stream, each.finding, now), each.position)
                for each in self._findings.listed(solved=True)
                if each.stream.repository_key in self._repositories
            ]
        else:
            rows = [(each.shown, each.position) for each in self.active(records, now)]
        matches = [(shown, position) for shown, position in rows if _meets(shown, filters)]
        rest = [each for each in matches if after is None or each[1] > after]
        page = rest[:PAGE_SIZE]
        following = page[-1][1] if len(rest) > PAGE_SIZE else None
        return FindingPage(
            now, len(matches), [shown for shown, _ in page], [position for _, position in page], following
        )

    def active(
        self, records: Sequence[ExceptionRecord], now: datetime, found: Sequence[Listed] | None = None
    ) -> list[Assessed]:
        """The open and reopened findings of the registered repositories, in the order of the list, each with what
        covers it. A mark counts the findings of its place, so those of one stream are compared together. `found` are
        the active findings, when the caller has already read them."""
        read = self._findings.listed(solved=False) if found is None else found
        listed = [each for each in read if each.stream.repository_key in self._repositories]
        streams: dict[Stream, list[Listed]] = {}
        for each in listed:
            streams.setdefault(each.stream, []).append(each)
        assessed: dict[str, Assessed] = {}
        for stream, rows in streams.items():
            named = self._named(records, stream, [row.finding for row in rows])
            for row, names in zip(rows, named, strict=True):
                shown = self._shown(stream, row.finding, now, names)
                # Only those whose count its place does not exceed: the others name it for its past alone.
                ids = frozenset(each.record.id for each in names if not each.exceeded)
                assessed[row.finding.finding_id] = Assessed(shown, row.position, ids)
        return [assessed[each.finding.finding_id] for each in listed]

    def detail(self, finding_id: str) -> FindingDetail:
        history = self._findings.history(finding_id)
        if history is None or history.stream.repository_key not in self._repositories:
            raise NotFoundError
        finding = history.finding
        now = self._clock()
        record = self._findings.records().get(history.stream, StreamRecord())
        success = record.state.last_success_at or finding.open_since
        others = [
            each.finding
            for each in self._findings.listed(solved=False)
            if each.stream == history.stream and each.finding.finding_id != finding.finding_id
        ]
        findings = [finding, *others]
        names = self._named(self._exceptions.all(), history.stream, findings)[0]
        scanned = [e for e in history.events if e.type is not EventType.NOT_EVALUATED]
        events: list[Event | CoverEvent] = [*scanned]
        events += cover_events(names, _open_periods(finding, scanned, now))
        return FindingDetail(
            self._shown(history.stream, finding, now, names),
            # A scan that is half written may have opened it after the last one that finished.
            finding.last_seen or max(success, finding.open_since),
            sorted(events, key=lambda event: event.at),
            _results(finding, findings) if finding.is_open else None,
            _image_of(finding, record.state.images),
        )

    def _named(
        self, records: Sequence[ExceptionRecord], stream: Stream, findings: Sequence[Finding]
    ) -> list[list[Naming]]:
        repository = self._repositories[stream.repository_key]
        by_id = {record.id: record for record in records}
        identities = [finding.identity for finding in findings]
        found = coverage.matching(
            [record.entry for record in records],
            identities,
            repository_id=repository.repository_id,
            branch=repository.branch,
            counted=False,
        )
        dates = coverage.dates_at_places(identities, [finding.open_since for finding in findings])
        return [
            [_naming(by_id[entry.id], since) for entry in entries] for since, entries in zip(dates, found, strict=True)
        ]

    def scans(self, repository_id: int | None, tool: Tool | None, before: str | None = None) -> ScanPage:
        self._check_repository(repository_id)
        now = self._clock()
        page: list[ReceivedScan] = []
        following = None
        for each in self._findings.received(before):
            if not self._selected(each.stream, repository_id, tool):
                continue
            if len(page) == PAGE_SIZE:
                following = page[-1].position
                break
            page.append(each)
        return ScanPage([self._scan(each, now) for each in page], following)

    def _check_repository(self, repository_id: int | None) -> None:
        listed = (each.repository_id for each in self._repositories.values())
        if repository_id is not None and repository_id not in listed:
            raise InvalidParameterError

    def _selected(self, stream: Stream, repository_id: int | None, tool: Tool | None) -> bool:
        repository = self._repositories.get(stream.repository_key)
        if repository is None or (tool is not None and stream.tool is not tool):
            return False
        return repository_id is None or repository.repository_id == repository_id

    def _name(self, repository: Repository) -> str | None:
        return repository.name or self._private_names.get(repository.repository_id)

    def _shown(self, stream: Stream, finding: Finding, now: datetime, names: Sequence[Naming] = ()) -> ShownFinding:
        """`names` are the exceptions and marks of the finding; a solved one is not evaluated."""
        repository = self._repositories[stream.repository_key]
        today = now.date()
        # Calendar days (UTC), as the age of a scan; a solved finding stops counting (A15).
        days = ((finding.solved_at or now).date() - finding.open_since.date()).days
        cover = None
        days_left = None
        deadline = DEADLINE_DAYS.get(finding.severity)
        if finding.is_open:
            within = [each.record for each in names if not each.exceeded]
            if chosen := coverage.chosen([record.entry for record in within], today):
                record = next(record for record in within if record.id == chosen.id)
                cover = Cover(record.id, record.type, record.last_day)
            if deadline is not None:
                paused = [each.entry for each in names]
                days_left = deadline - coverage.days_used(paused, finding.open_since.date(), today)
        overdue = cover is None and days_left is not None and days_left < 0
        return ShownFinding(
            repository.repository_id,
            self._name(repository),
            stream.tool,
            finding,
            days,
            overdue,
            cover,
            days_left,
        )

    def _scan(self, received: ReceivedScan, now: datetime) -> ShownScan:
        repository = self._repositories[received.stream.repository_key]
        return ShownScan(
            repository.repository_id,
            self._name(repository),
            received.stream.tool,
            received.scan,
            availability(received.scan, now),
        )


def _naming(record: ExceptionRecord, since: Sequence[datetime]) -> Naming:
    """`since` are the openings of the results at the place of a finding, oldest first: the one after the count of a
    mark is when its place was exceeded."""
    limit = record.scope.count if isinstance(record.scope, CheckovMark | GitleaksMark) else len(since)
    return Naming(record, since[limit] if limit < len(since) else None)


def _results(finding: Finding, findings: Sequence[Finding]) -> int:
    """A mark of pip-audit names the vulnerability, not a number of results."""
    if isinstance(finding.identity, PipAuditIdentity):
        return 1
    return len(coverage.results_at(finding.identity, [each.identity for each in findings]))


def _image_of(finding: Finding, images: Sequence[Image]) -> Image | None:
    identity = finding.identity
    if not isinstance(identity, EcrIdentity):
        return None
    if not finding.is_open:
        return finding.solved_image
    return next((image for image in images if image.name == identity.image), None)


def _open_periods(finding: Finding, events: Sequence[Event], now: datetime) -> list[tuple[datetime, datetime]]:
    """From each opening until the finding was solved; the last one, until now if it still is open."""
    periods: list[tuple[datetime, datetime]] = []
    opened = None
    for event in events:
        if event.type is not EventType.SOLVED:
            opened = opened or event.at
        elif opened:
            if event.at <= finding.open_since:
                periods.append((opened, event.at))
            opened = None
    return [*periods, (finding.open_since, finding.solved_at or now)]


def _meets(shown: ShownFinding, filters: Filters) -> bool:
    finding = shown.finding
    result = shown.cover.type.result if shown.cover else None
    # Without a state, and with the state of a scan, only the open ones: a covered finding is asked for by name.
    if result is not filters.covered:
        return False
    if filters.repository_id is not None and shown.repository_id != filters.repository_id:
        return False
    if filters.tool is not None and shown.tool is not filters.tool:
        return False
    if filters.status is not None and finding.status is not filters.status:
        return False
    if filters.without_severity:
        return finding.severity is None
    return filters.severity is None or finding.severity is filters.severity
