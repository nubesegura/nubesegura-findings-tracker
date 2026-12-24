"""The page of stage 1 (design 6): what every registered repository has now, written again after each handled report.

Two reports at once: the streams are read, the page is written and the streams are read again; if anything moved in
between, it starts over. So whoever writes the page last sees afterwards that it is stale, and replaces it. A writer
that fails raises, the report is delivered again, and a repeated report writes the page again.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from findings_tracker.application.process import History, Stream, StreamRecord, as_before
from findings_tracker.domain.history import Finding
from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import Tool
from findings_tracker.domain.repository_state import RepositoryStatus, ToolHistory, list_order, repository_status

# Each new attempt means that a report was processed while the page was being written.
MAX_ATTEMPTS = 5


class PageNotWrittenError(Exception):
    """The history is stored; the page is missing or old until the report is delivered again."""


@dataclass(frozen=True)
class ListedFinding:
    tool: Tool
    finding: Finding
    # The last scan that saw it (criterion 2.2).
    last_seen: datetime


@dataclass(frozen=True)
class RepositorySummary:
    repository_id: int
    # `None` for a private repository without a configured name.
    name: str | None
    status: RepositoryStatus
    # Tools with a scan that is half written: their findings are shown as they were before it.
    updating: frozenset[Tool]
    findings: tuple[ListedFinding, ...]


@dataclass(frozen=True)
class Summary:
    at: datetime
    repositories: tuple[RepositorySummary, ...]


class Page(Protocol):
    def write(self, summary: Summary) -> None: ...


class Overview:
    def __init__(
        self,
        registry: Registry,
        history: History,
        page: Page,
        private_names: Mapping[int, str],
        clock: Callable[[], datetime],
    ) -> None:
        """`private_names` are shown only in the page; `clock` gives the current time in UTC."""
        self._registry = registry
        self._history = history
        self._page = page
        self._private_names = private_names
        self._clock = clock

    def publish(self) -> None:
        try:
            records = self._history.records()
            for _ in range(MAX_ATTEMPTS):
                self._page.write(self.collect(records))
                latest = self._history.records()
                if latest == records:
                    return
                records = latest
        except Exception as error:
            raise PageNotWrittenError from error
        raise PageNotWrittenError

    def collect(self, records: Mapping[Stream, StreamRecord]) -> Summary:
        now = self._clock()
        found = [self._repository(repository, records, now) for repository in self._registry.repositories]
        found.sort(key=lambda each: (list_order(each.status), each.name or "", each.repository_id))
        return Summary(now, tuple(found))

    def _repository(
        self, repository: Repository, records: Mapping[Stream, StreamRecord], now: datetime
    ) -> RepositorySummary:
        own = {
            stream.tool: (stream, record)
            for stream, record in records.items()
            if stream.repository_key == repository.stream_key
        }
        histories = {
            tool: ToolHistory(record.last_scan, record.state.last_success_at, record.open_by_severity)
            for tool, (_, record) in own.items()
        }
        findings: list[ListedFinding] = []
        for tool, (stream, record) in own.items():
            stored = self._history.read(stream).findings
            before, _ = as_before(stored, record.pending.order if record.pending else None)
            findings.extend(
                ListedFinding(tool, finding, finding.last_seen or record.state.last_success_at or finding.open_since)
                for finding in before
            )
        return RepositorySummary(
            repository.repository_id,
            repository.name or self._private_names.get(repository.repository_id),
            repository_status(frozenset(repository.workflows), histories, now),
            frozenset(tool for tool, (_, record) in own.items() if record.pending),
            tuple(findings),
        )
