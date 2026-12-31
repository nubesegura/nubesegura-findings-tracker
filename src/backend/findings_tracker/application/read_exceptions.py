"""The exceptions as the portal shows them: the list, one with its findings and its audit, and what the form needs
(design 3.1, criteria 1.1 to 1.4)."""

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import (
    PAGE_SIZE,
    Assessed,
    Exceptions,
    Findings,
    Listed,
    ReadFindings,
    ShownFinding,
)
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.domain.exception_record import ExceptionRecord, RecordState
from findings_tracker.domain.identity import CheckovIdentity
from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import Tool


@dataclass(frozen=True)
class AuditedOperation:
    """One operation of the audit; without `result`, only its intent was written."""

    action: str
    at: str
    by: str
    result: str | None
    before: Mapping[str, Any] | None
    after: Mapping[str, Any] | None
    request: str | None


class Audit(Protocol):
    def operations(self, record_id: str) -> Sequence[AuditedOperation]:
        """Oldest first. Raise StoreUnavailableError when it cannot be read."""


@dataclass(frozen=True)
class ShownException:
    record: ExceptionRecord
    state: RecordState
    # `None` for a private repository without a configured name, and for one that left the list.
    repository: str | None
    # Days from today to the last day, only while it is in force.
    days_left: int | None
    # The active findings that it covers now.
    findings_count: int
    pipeline_uses_it: bool


@dataclass(frozen=True)
class ExceptionList:
    at: datetime
    exceptions: Sequence[ShownException]


@dataclass(frozen=True)
class ExceptionDetail:
    shown: ShownException
    findings: Sequence[ShownFinding]
    audit: Sequence[AuditedOperation]


@dataclass(frozen=True)
class FormRepository:
    repository_id: int
    name: str | None
    branch: str
    tools: tuple[Tool, ...]


@dataclass(frozen=True)
class FormData:
    repositories: Sequence[FormRepository]
    checkov_rules: Sequence[str]


def known_rules(records: Mapping[Stream, StreamRecord], active: Iterable[Listed], streams: Collection[str]) -> set[str]:
    """The rules that an exception can name: those that the last Checkov scan of a registered repository ran, and
    those of its active findings."""
    rules = {
        rule for stream, record in records.items() if stream.repository_key in streams for rule in record.rules_run
    }
    return rules | {
        each.finding.identity.rule
        for each in active
        if each.stream.repository_key in streams and isinstance(each.finding.identity, CheckovIdentity)
    }


class ReadExceptions:
    def __init__(
        self,
        registry: Registry,
        exceptions: Exceptions,
        findings: Findings,
        read_findings: ReadFindings,
        audit: Audit,
        private_names: Mapping[int, str],
        clock: Callable[[], datetime],
    ) -> None:
        """`clock` gives the current time in UTC."""
        self._repositories = {each.repository_id: each for each in registry.repositories}
        self._exceptions = exceptions
        self._findings = findings
        self._read_findings = read_findings
        self._audit = audit
        self._private_names = private_names
        self._clock = clock

    def list(self) -> ExceptionList:
        now = self._clock()
        records = self._exceptions.all()
        active = self._read_findings.active(records, now)
        shown = [self._shown(record, active, now) for record in records]
        return ExceptionList(now, sorted(shown, key=_place))

    def detail(self, record_id: str) -> ExceptionDetail:
        now = self._clock()
        records = self._exceptions.all()
        record = next((each for each in records if each.id == record_id), None)
        if record is None:
            raise NotFoundError
        active = self._read_findings.active(records, now)
        shown = self._shown(record, active, now)
        covered = [each.shown for each in active if _covers(shown, each)]
        return ExceptionDetail(shown, covered[:PAGE_SIZE], self._audit.operations(record.id))

    def form(self) -> FormData:
        streams = {each.stream_key for each in self._repositories.values()}
        rules = known_rules(self._findings.records(), self._findings.listed(solved=False), streams)
        repositories = [
            FormRepository(
                each.repository_id,
                self._name(each),
                each.branch,
                tuple(tool for tool in Tool if tool in each.workflows),
            )
            for each in self._repositories.values()
        ]
        return FormData(sorted(repositories, key=lambda each: (each.name or "", each.repository_id)), sorted(rules))

    def _name(self, repository: Repository) -> str | None:
        return repository.name or self._private_names.get(repository.repository_id)

    def _shown(self, record: ExceptionRecord, active: Sequence[Assessed], now: datetime) -> ShownException:
        return shown_exception(record, self._repositories, self._private_names, active, now)


def shown_exception(
    record: ExceptionRecord,
    repositories: Mapping[int, Repository],
    private_names: Mapping[int, str],
    active: Sequence[Assessed],
    now: datetime,
) -> ShownException:
    """One entry with what is calculated when read. `active` are the active findings, assessed with `record`."""
    state = record.state(now.date())
    repository = repositories.get(record.repository_id)
    in_force = state is RecordState.IN_FORCE
    days_left = (record.last_day - now.date()).days if in_force and record.last_day else None
    count = sum(record.id in each.names for each in active) if in_force else 0
    name = (repository.name or private_names.get(repository.repository_id)) if repository else None
    uses_it = repository is not None and record.tool in repository.exceptions_api
    return ShownException(record, state, name, days_left, count, uses_it)


def _covers(shown: ShownException, assessed: Assessed) -> bool:
    return shown.state is RecordState.IN_FORCE and shown.record.id in assessed.names


def _place(shown: ShownException) -> tuple[bool, float, str]:
    """Those in force first, the one that ends soonest before the others and those without an end last; then the
    rest, the newest first."""
    record = shown.record
    if shown.state is RecordState.IN_FORCE:
        return False, record.last_day.toordinal() if record.last_day else float("inf"), record.id
    return True, -record.created_at.timestamp(), record.id
