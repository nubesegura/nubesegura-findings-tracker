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
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.exception_record import ExceptionRecord, RecordState
from findings_tracker.domain.hook_exceptions import ID_PREFIX, HookControl, HookRecord, KeyParts, hook_id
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
class ShownHook:
    """An exception of a hook: it has no repository and no finding."""

    record: HookRecord
    state: RecordState
    days_left: int | None
    # `None` for a key that the hooks never ask for.
    key: KeyParts | None


def shown_hook(
    record: HookRecord, now: datetime, controls: Mapping[str, HookControl], state: RecordState | None = None
) -> ShownHook:
    """`state` is given for one that no longer exists."""
    state = state or record.state(now.date(), controls)
    key = None if "never_asked" in record.problems(now.date(), controls) else record.key_parts
    last_day = record.last_day
    days_left = (last_day - now.date()).days if state is RecordState.IN_FORCE and last_day else None
    return ShownHook(record, state, days_left, key)


def removed_hook(record_id: str, operations: Sequence[AuditedOperation]) -> HookRecord | None:
    """The record that its table no longer has, as its audit last knew it, or `None` when the audit does not show
    that it existed: a registration that was refused or not confirmed leaves only what it asked for."""
    for operation in reversed(operations):
        known = operation.after if operation.result == "done" and operation.after else operation.before
        if not known:
            continue
        scope = known.get("scope") or {}
        account_id, exception_key = scope.get("account_id"), scope.get("exception_key")
        if not isinstance(account_id, str) or not isinstance(exception_key, str):
            continue
        if hook_id(account_id, exception_key) != record_id:
            continue
        names = {"reason": "reason", "created_at": "created_at", "created_by": "created_by", "last_day": "expires_on"}
        attributes = {stored: known[name] for name, stored in names.items() if isinstance(known.get(name), str)}
        return HookRecord(account_id, exception_key, attributes)
    return None


class Hooks(Protocol):
    def all(self) -> Sequence[HookRecord]:
        """Raise StoreUnavailableError when the table cannot be read."""


@dataclass(frozen=True)
class ExceptionList:
    at: datetime
    exceptions: Sequence[ShownException | ShownHook]
    # `off`, `ok`, or `unavailable`: then the list is incomplete.
    hooks: str
    # Whether the portal can write them; if not, only the command manages them.
    hooks_writable: bool = False


@dataclass(frozen=True)
class ExceptionDetail:
    shown: ShownException | ShownHook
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
        hooks: Hooks | None = None,
        hook_controls: Mapping[str, HookControl] | None = None,
        hooks_writable: bool = False,
    ) -> None:
        """`clock` gives the current time in UTC; without `hooks`, their exceptions are off."""
        self._repositories = {each.repository_id: each for each in registry.repositories}
        self._exceptions = exceptions
        self._findings = findings
        self._read_findings = read_findings
        self._audit = audit
        self._private_names = private_names
        self._clock = clock
        self._hooks = hooks
        self._hooks_writable = hooks_writable and hooks is not None
        self._hook_controls = hook_controls or {}

    def list(self) -> ExceptionList:
        now = self._clock()
        records = self._exceptions.all()
        active = self._read_findings.active(records, now)
        shown: list[ShownException | ShownHook] = [self._shown(record, active, now) for record in records]
        hooks = "off"
        if self._hooks:
            try:
                shown += [shown_hook(record, now, self._hook_controls) for record in self._hooks.all()]
                hooks = "ok"
            except StoreUnavailableError:
                hooks = "unavailable"
        return ExceptionList(now, sorted(shown, key=_place), hooks, self._hooks_writable)

    def detail(self, record_id: str) -> ExceptionDetail:
        now = self._clock()
        if record_id.startswith(ID_PREFIX):
            return self._hook_detail(record_id, now)
        records = self._exceptions.all()
        record = next((each for each in records if each.id == record_id), None)
        if record is None:
            raise NotFoundError
        active = self._read_findings.active(records, now)
        shown = self._shown(record, active, now)
        covered = [each.shown for each in active if _covers(shown, each)]
        return ExceptionDetail(shown, covered[:PAGE_SIZE], self._audit.operations(record.id))

    def _hook_detail(self, record_id: str, now: datetime) -> ExceptionDetail:
        if not self._hooks:
            raise NotFoundError
        record = next((each for each in self._hooks.all() if each.id == record_id), None)
        operations = self._audit.operations(record_id)
        if record:
            return ExceptionDetail(shown_hook(record, now, self._hook_controls), [], operations)
        removed = removed_hook(record_id, operations)
        if removed is None:
            raise NotFoundError
        return ExceptionDetail(shown_hook(removed, now, self._hook_controls, RecordState.WITHDRAWN), [], operations)

    def form(self) -> FormData:
        streams = {each.stream_key for each in self._repositories.values()}
        rules = known_rules(self._findings.records(), self._findings.listed(solved=False), streams)
        repositories = [
            FormRepository(
                each.repository_id,
                self._name(each),
                each.branch,
                # Nothing of an image can be accepted (5.5).
                tuple(tool for tool in Tool if tool in each.workflows and tool is not Tool.ECR),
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


def _place(shown: ShownException | ShownHook) -> tuple[bool, float, str]:
    """Those in force first, the one that ends soonest before the others and those without an end last; then the
    rest, the newest first."""
    record = shown.record
    if shown.state is RecordState.IN_FORCE:
        return False, record.last_day.toordinal() if record.last_day else float("inf"), record.id
    return True, -record.created_at.timestamp() if record.created_at else 0.0, record.id
