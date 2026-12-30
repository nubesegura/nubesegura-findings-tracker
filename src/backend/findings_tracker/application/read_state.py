"""The state of every registered repository, as the portal shows it (design 4.5, criteria 3.1 to 3.4). It needs only
the state of the streams: no finding is read."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from findings_tracker.application.process import Stream, StreamRecord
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


@dataclass(frozen=True)
class ListedRepository:
    repository_id: int
    # `None` for a private repository without a configured name.
    name: str | None
    status: RepositoryStatus


@dataclass(frozen=True)
class State:
    at: datetime
    repositories: tuple[ListedRepository, ...]


def status_of(repository: Repository, records: Mapping[Stream, StreamRecord], now: datetime) -> RepositoryStatus:
    histories = {
        stream.tool: ToolHistory(record.last_scan, record.state.last_success_at, record.open_by_severity)
        for stream, record in records.items()
        if stream.repository_key == repository.stream_key
    }
    return repository_status(frozenset(repository.workflows), histories, now)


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


def _portal_status(repository: Repository, records: Mapping[Stream, StreamRecord], now: datetime) -> RepositoryStatus:
    """A repository with a scan that is half written never reads as free of findings."""
    shown = {stream: _unfinished_as_failed(record) for stream, record in records.items()}
    status = status_of(repository, shown, now)
    # Also for a tool that is no longer expected, whose failure does not count in the state.
    if status.state is RepositoryState.NO_FINDINGS and any(
        record.pending for stream, record in records.items() if stream.repository_key == repository.stream_key
    ):
        return replace(status, state=RepositoryState.SCAN_FAILED)
    return status


class ReadState:
    def __init__(
        self, registry: Registry, states: States, private_names: Mapping[int, str], clock: Callable[[], datetime]
    ) -> None:
        """`clock` gives the current time in UTC."""
        self._registry = registry
        self._states = states
        self._private_names = private_names
        self._clock = clock

    def __call__(self) -> State:
        records = self._states.records()
        now = self._clock()
        listed = [
            ListedRepository(
                repository.repository_id,
                repository.name or self._private_names.get(repository.repository_id),
                _portal_status(repository, records, now),
            )
            for repository in self._registry.repositories
        ]
        return State(now, in_list_order(listed))
