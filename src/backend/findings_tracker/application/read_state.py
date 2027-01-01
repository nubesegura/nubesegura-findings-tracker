"""The state of every registered repository, as the portal shows it (design 4.5, criteria 3.1 to 3.4): the state of
the streams, and the active findings to leave the covered ones out of the open numbers (design 2.3)."""

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import Exceptions, Listed
from findings_tracker.domain import coverage
from findings_tracker.domain.coverage import Result
from findings_tracker.domain.exception_record import ExceptionRecord
from findings_tracker.domain.history import Outcome, ScanRecord
from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import FailureReason
from findings_tracker.domain.repository_state import (
    RepositoryState,
    RepositoryStatus,
    ToolHistory,
    list_order,
    repository_status,
)


class States(Protocol):
    def records(self) -> Mapping[Stream, StreamRecord]:
        """The state of every stream. Raise StoreUnavailableError when it cannot be read."""

    def active(self) -> Iterable[Listed]:
        """The open and reopened findings. Raise StoreUnavailableError when they cannot be read."""


@dataclass(frozen=True)
class ListedRepository:
    repository_id: int
    # `None` for a private repository without a configured name.
    name: str | None
    status: RepositoryStatus
    # The active findings that an exception or a mark covers.
    covered: Mapping[Result, int]


@dataclass(frozen=True)
class State:
    at: datetime
    repositories: tuple[ListedRepository, ...]


def status_of(
    repository: Repository, records: Mapping[Stream, StreamRecord], now: datetime, *, covered: bool = False
) -> RepositoryStatus:
    histories = {
        stream.tool: ToolHistory(
            record.last_scan, record.state.last_success_at, record.open_by_severity, record.state.images
        )
        for stream, record in records.items()
        if stream.repository_key == repository.stream_key
    }
    return repository_status(frozenset(repository.workflows), histories, now, covered=covered)


def in_list_order[T: ListedRepository](repositories: list[T]) -> tuple[T, ...]:
    """A17, and by name inside the same place."""
    return tuple(sorted(repositories, key=lambda each: (list_order(each.status), each.name or "", each.repository_id)))


def _unfinished_as_failed(record: StreamRecord) -> StreamRecord:
    """A scan that is half written has not changed the totals yet (design 4.4), so it cannot read as finished."""
    pending = record.pending
    if pending is None:
        return record
    scan = ScanRecord(pending.order, pending.at, pending.commit, None, Outcome.FAILED, FailureReason.TOOL_ERROR)
    return replace(record, last_scan=scan)


def _without_covered(
    repository: Repository,
    records: Mapping[Stream, StreamRecord],
    active: Sequence[Listed],
    exceptions: Sequence[ExceptionRecord],
    now: datetime,
) -> tuple[dict[Stream, StreamRecord], Counter[Result]]:
    """The streams of the repository with only their open findings, and how many the others cover. The index of the
    findings arrives a moment after the state: of the two numbers of what is open, the larger one counts."""
    shown: dict[Stream, StreamRecord] = {}
    covered: Counter[Result] = Counter()
    for stream, record in records.items():
        if stream.repository_key != repository.stream_key:
            continue
        findings = [each.finding for each in active if each.stream == stream]
        found = coverage.covering(
            [each.entry for each in exceptions],
            [finding.identity for finding in findings],
            repository_id=repository.repository_id,
            branch=repository.branch,
            today=now.date(),
        )
        left = Counter(finding.severity for finding, entry in zip(findings, found, strict=True) if entry is None)
        hidden = Counter(finding.severity for finding, entry in zip(findings, found, strict=True) if entry)
        covered.update(entry.result for entry in found if entry)
        totals = {
            severity: max(left[severity], record.open_by_severity.get(severity, 0) - hidden[severity])
            for severity in left.keys() | record.open_by_severity.keys()
        }
        shown[stream] = replace(record, open_by_severity=totals)
    return shown, covered


def _portal_status(
    repository: Repository, records: Mapping[Stream, StreamRecord], now: datetime, *, covered: bool
) -> RepositoryStatus:
    """A repository with a scan that is half written never reads as free of findings."""
    shown = {stream: _unfinished_as_failed(record) for stream, record in records.items()}
    status = status_of(repository, shown, now, covered=covered)
    # Also for a tool that is no longer expected, whose failure does not count in the state.
    free = (RepositoryState.NO_OPEN_FINDINGS, RepositoryState.NO_FINDINGS)
    if status.state in free and any(
        record.pending for stream, record in records.items() if stream.repository_key == repository.stream_key
    ):
        return replace(status, state=RepositoryState.SCAN_FAILED)
    return status


class ReadState:
    def __init__(
        self,
        registry: Registry,
        states: States,
        exceptions: Exceptions,
        private_names: Mapping[int, str],
        clock: Callable[[], datetime],
    ) -> None:
        """`clock` gives the current time in UTC."""
        self._registry = registry
        self._states = states
        self._exceptions = exceptions
        self._private_names = private_names
        self._clock = clock

    def __call__(self) -> State:
        records = self._states.records()
        active = list(self._states.active())
        exceptions = self._exceptions.all()
        now = self._clock()
        listed = []
        for repository in self._registry.repositories:
            open_records, covered = _without_covered(repository, records, active, exceptions, now)
            listed.append(
                ListedRepository(
                    repository.repository_id,
                    repository.name or self._private_names.get(repository.repository_id),
                    _portal_status(repository, open_records, now, covered=bool(covered)),
                    covered,
                )
            )
        return State(now, in_list_order(listed))
