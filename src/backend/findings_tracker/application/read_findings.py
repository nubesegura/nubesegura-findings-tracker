"""The findings, the history of one finding and the scans received, as the portal shows them (design 4.5, criteria
2.7 and 4.1 to 4.6, assumptions A6, A7 and A14 to A16).

Only the streams of registered repositories are shown, as in the list of repositories. Filters are applied here; the
days open, the overdue mark and the last date seen are calculated when read.
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_report import Availability, InvalidParameterError, NotFoundError, availability
from findings_tracker.domain.history import Event, EventType, Finding, ScanRecord, Status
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


@dataclass(frozen=True)
class Filters:
    """Every condition that is given has to be met. Without a state: the open and reopened ones (A14)."""

    repository_id: int | None = None
    tool: Tool | None = None
    severity: Severity | None = None
    # "No severity" is asked for on its own, since `severity=None` asks for nothing.
    without_severity: bool = False
    status: Status | None = None


@dataclass(frozen=True)
class ShownFinding:
    repository_id: int
    # `None` for a private repository without a configured name.
    repository: str | None
    tool: Tool
    finding: Finding
    days_open: int
    overdue: bool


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
    events: Sequence[Event]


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
        self, registry: Registry, findings: Findings, private_names: Mapping[int, str], clock: Callable[[], datetime]
    ) -> None:
        """`clock` gives the current time in UTC."""
        self._findings = findings
        self._private_names = private_names
        self._clock = clock
        self._repositories = {each.stream_key: each for each in registry.repositories}

    def page(self, filters: Filters, after: str | None = None) -> FindingPage:
        self._check_repository(filters.repository_id)
        now = self._clock()
        matches = [
            each
            for each in self._findings.listed(solved=filters.status is Status.SOLVED)
            if self._selected(each.stream, filters.repository_id, filters.tool) and _meets(each.finding, filters)
        ]
        rest = [each for each in matches if after is None or each.position > after]
        shown = rest[:PAGE_SIZE]
        following = shown[-1].position if len(rest) > PAGE_SIZE else None
        rows = [self._shown(each.stream, each.finding, now) for each in shown]
        return FindingPage(now, len(matches), rows, [each.position for each in shown], following)

    def detail(self, finding_id: str) -> FindingDetail:
        history = self._findings.history(finding_id)
        if history is None or history.stream.repository_key not in self._repositories:
            raise NotFoundError
        finding = history.finding
        record = self._findings.records().get(history.stream, StreamRecord())
        success = record.state.last_success_at or finding.open_since
        return FindingDetail(
            self._shown(history.stream, finding, self._clock()),
            # A scan that is half written may have opened it after the last one that finished.
            finding.last_seen or max(success, finding.open_since),
            [event for event in history.events if event.type is not EventType.NOT_EVALUATED],
        )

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

    def _shown(self, stream: Stream, finding: Finding, now: datetime) -> ShownFinding:
        repository = self._repositories[stream.repository_key]
        # Calendar days (UTC), as the age of a scan; a solved finding stops counting (A15).
        days = ((finding.solved_at or now).date() - finding.open_since.date()).days
        deadline = DEADLINE_DAYS.get(finding.severity)
        overdue = finding.is_open and deadline is not None and days > deadline
        return ShownFinding(repository.repository_id, self._name(repository), stream.tool, finding, days, overdue)

    def _scan(self, received: ReceivedScan, now: datetime) -> ShownScan:
        repository = self._repositories[received.stream.repository_key]
        return ShownScan(
            repository.repository_id,
            self._name(repository),
            received.stream.tool,
            received.scan,
            availability(received.scan, now),
        )


def _meets(finding: Finding, filters: Filters) -> bool:
    if filters.status is not None and finding.status is not filters.status:
        return False
    if filters.without_severity:
        return finding.severity is None
    return filters.severity is None or finding.severity is filters.severity
