"""Register, change, withdraw, mark and undo (design 2.1, 2.2 and 7): validation, the intent in the audit, one
conditional write, its result and an email. Everything that the answer needs is read before the write, so that a
failure of a read can never say that nothing changed after something did."""

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from findings_tracker.application.read_exceptions import ShownException, ShownHook, known_rules, shown_exception
from findings_tracker.application.read_findings import Findings, Listed, ReadFindings, ShownFinding
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain import coverage, registration
from findings_tracker.domain.coverage import (
    CheckovMark,
    CheckovScope,
    GitleaksMark,
    Match,
    PipAuditMark,
    Result,
    SoftwareScope,
    values_of,
)
from findings_tracker.domain.exception_record import Action, ExceptionRecord, RecordState, RecordType, Revision
from findings_tracker.domain.hook_exceptions import HookRecord
from findings_tracker.domain.identity import CheckovIdentity, EcrIdentity, GitleaksIdentity, Identity, PipAuditIdentity
from findings_tracker.domain.registration import InvalidRegistrationError, MarkRequest, Registration, creator_of
from findings_tracker.domain.registry import Registry, Repository

# A change keeps its history in the item; a withdrawal always fits.
MAX_CHANGES = 100
# Seconds that must be left in the invocation to start the audit, and to start the write.
INTENT_SECONDS = 7
WRITE_SECONDS = 5
DONE, REFUSED, NOT_CONFIRMED = "done", "refused", "not_confirmed"


class RejectedError(Exception):
    """The database refused the write: it was not applied."""


class ConditionFailedError(RejectedError):
    """The condition of the write did not hold."""


class UnavailableError(Exception):
    """Nothing changed."""


class NotConfirmedError(Exception):
    """It may have changed."""


class DuplicateError(Exception):
    def __init__(self, record: ExceptionRecord | HookRecord, state: RecordState | None = None) -> None:
        """`state` is given for a hook, whose equal record may be one that the hooks do not use."""
        super().__init__("duplicate")
        self.record = record
        self.state = state


class ChangedError(Exception):
    """The version that was shown is old, or what it names is no longer in force."""

    def __init__(self, present: ShownException | ShownHook) -> None:
        super().__init__("changed")
        self.present = present


class CoveredError(Exception):
    def __init__(self, record_id: str) -> None:
        super().__init__("covered")
        self.id = record_id


@dataclass(frozen=True)
class Actor:
    subject: str
    user_name: str
    request: str


@dataclass(frozen=True)
class Operation:
    """What the audit keeps of one write, before and after."""

    audit_id: str
    action: Action
    at: datetime
    actor: Actor
    before: ExceptionRecord | HookRecord | None
    # `None` when the record was deleted.
    after: ExceptionRecord | HookRecord | None

    @property
    def record(self) -> ExceptionRecord | HookRecord:
        record = self.after or self.before
        assert record  # noqa: S101 - an operation has one of the two
        return record


class Store(Protocol):
    """Reads and one attempt for each conditional write. Both raise StoreUnavailableError; a write raises it when
    it cannot tell whether it was applied, and RejectedError when it was not."""

    def all(self) -> Sequence[ExceptionRecord]: ...

    def find(self, key: str) -> ExceptionRecord | None: ...

    def create(self, record: ExceptionRecord) -> None:
        """Only if its key is new; raise ConditionFailedError if not."""

    def replace(self, record: ExceptionRecord, shown_version: int, today: str) -> None:
        """Only over `shown_version`, not ended and not expired on `today`; raise ConditionFailedError if not."""


class AuditWriter(Protocol):
    def intent(self, operation: Operation) -> None:
        """Raise StoreUnavailableError when it was not written."""

    def result(self, operation: Operation, result: str) -> None:
        """Raise StoreUnavailableError when it was not written."""


class Notice(Protocol):
    def send(self, request: str) -> bool:
        """The email that something changed; `False` when it could not be sent."""


@dataclass(frozen=True)
class Written:
    shown: ShownException | ShownHook
    notice_sent: bool
    # Something accepted that may not do what was meant: the code of it.
    warning: str | None = None


@dataclass(frozen=True)
class Reviewed:
    scope: Match
    findings: Sequence[ShownFinding]


class WriteSteps:
    """The order of every write (design 2.2): the intent in the audit, one attempt, its result and an email."""

    def __init__(self, audit: AuditWriter, notice: Notice, report: Callable[[str], None]) -> None:
        self._audit = audit
        self._notice = notice
        self._report = report

    def run(
        self,
        operation: Operation,
        write: Callable[[], None],
        applied: Callable[[bool], bool],
        remaining: Callable[[], float],
    ) -> bool | None:
        """Whether the email was sent, or `None` when the write was refused. `applied` reads whether what was sent is
        there; it is told whether the database refused the write."""
        if remaining() < INTENT_SECONDS:
            raise UnavailableError
        self._audit.intent(operation)
        if remaining() < WRITE_SECONDS:
            self._record(operation, REFUSED)
            raise UnavailableError
        result = self._attempt(write, applied)
        self._record(operation, result)
        if result == REFUSED:
            return None
        sent = self._notice.send(operation.actor.request)
        if not sent:
            self._report("email_not_sent")
        if result == NOT_CONFIRMED:
            self._report("not_confirmed")
            raise NotConfirmedError
        return sent

    def _attempt(self, write: Callable[[], None], applied: Callable[[bool], bool]) -> str:
        """After a timeout or a refusal, a consistent read says whether the write is there. A write without answer
        that the read does not see may still be applied."""
        try:
            write()
            return DONE
        except (RejectedError, StoreUnavailableError) as error:
            refused = isinstance(error, RejectedError)
            unseen = REFUSED if refused else NOT_CONFIRMED
            try:
                return DONE if applied(refused) else unseen
            except StoreUnavailableError:
                return NOT_CONFIRMED

    def _record(self, operation: Operation, result: str) -> None:
        try:
            self._audit.result(operation, result)
        except StoreUnavailableError:
            # The answer stays true; the alarm tells that the audit is not complete.
            self._report("result_not_written")


@dataclass(frozen=True)
class _Present:
    """What was read before deciding."""

    now: datetime
    records: Sequence[ExceptionRecord]
    listed: Sequence[Listed]


class ManageExceptions:
    def __init__(
        self,
        registry: Registry,
        store: Store,
        findings: Findings,
        read_findings: ReadFindings,
        private_names: Mapping[int, str],
        audit: AuditWriter,
        notice: Notice,
        clock: Callable[[], datetime],
        new_id: Callable[[], str],
        report: Callable[[str], None],
    ) -> None:
        """`clock` gives the current time in UTC; `report` records an event that the alarm counts."""
        self._registry = registry
        self._by_id = {each.repository_id: each for each in registry.repositories}
        self._by_stream = {each.stream_key: each for each in registry.repositories}
        self._store = store
        self._findings = findings
        self._read_findings = read_findings
        self._private_names = private_names
        self._steps = WriteSteps(audit, notice, report)
        self._clock = clock
        self._new_id = new_id

    # ------------------------------------------------------------ Register
    def review(self, body: Mapping[str, object], actor: Actor) -> Reviewed:
        """What a registration would cover now. It writes nothing."""
        present = self._present()
        record = self._registration(body, present, actor)
        assessed = self._read_findings.active(present.records, present.now, present.listed)
        covered = self._matched(record, present.listed)
        return Reviewed(record.scope, [each.shown for each in assessed if each.shown.finding.finding_id in covered])

    def register(self, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]) -> Written:
        present = self._present()
        record = self._registration(body, present, actor)
        return self._create(record, present, actor, Action.REGISTER, remaining)

    def _registration(self, body: Mapping[str, object], present: _Present, actor: Actor) -> ExceptionRecord:
        rules = known_rules(self._findings.records(), present.listed, set(self._by_stream))
        asked = registration.registration(body, set(self._by_id), rules, present.now.date())
        scope = self._scope(asked, present.listed)
        same = self._equal(asked.type, asked.repository_id, scope, present.records, present.now)
        if same:
            raise DuplicateError(same)
        return self._new_record(asked.type, asked.repository_id, scope, asked.reason, actor, present, asked)

    def _scope(self, asked: Registration, listed: Iterable[Listed]) -> CheckovScope | SoftwareScope:
        if asked.type is RecordType.CHECKOV:
            return CheckovScope(asked.rule, asked.branch, asked.resource)
        # Every identifier that the findings of today give to this vulnerability.
        identifiers = {asked.vulnerability}
        repository = self._by_id[asked.repository_id]
        for each in listed:
            identity = each.finding.identity
            if (
                each.stream.repository_key == repository.stream_key
                and isinstance(identity, PipAuditIdentity)
                and identity.package == asked.package
                and asked.vulnerability in identity.identifiers
            ):
                identifiers |= identity.identifiers
        if len(identifiers) > registration.MAX_IDENTIFIERS:
            raise InvalidRegistrationError({"vulnerability": "too_many"})
        return SoftwareScope(asked.package, frozenset(identifiers))

    def _equal(
        self,
        type_: RecordType,
        repository_id: int,
        scope: Match,
        records: Iterable[ExceptionRecord],
        now: datetime,
    ) -> ExceptionRecord | None:
        """One in force with the same scope; for software, with any shared identifier."""

        def same(other: Match) -> bool:
            if isinstance(scope, SoftwareScope) and isinstance(other, SoftwareScope):
                return scope.package == other.package and bool(scope.identifiers & other.identifiers)
            return scope == other

        for record in records:
            in_force = record.state(now.date()) is RecordState.IN_FORCE
            if in_force and record.repository_id == repository_id and record.type is type_ and same(record.scope):
                return record
        return None

    # ------------------------------------------------------------ Mark
    def mark(self, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]) -> Written:
        asked = registration.mark(body)
        present = self._present()
        if asked.finding_id:
            repository, identity, identities = self._listed_finding(asked.finding_id, present.listed)
        else:
            assert asked.scanned  # noqa: S101 - the request has one of the two
            found = self._by_id.get(asked.scanned.repository_id)
            if found is None:
                raise InvalidRegistrationError({"repository_id": "not_in_catalog"})
            repository, identity = found, asked.scanned.identity
            identities = [identity] * asked.scanned.count
        # Nothing of an image can be marked (5.5).
        if isinstance(identity, EcrIdentity):
            raise InvalidRegistrationError({"mark": "format"})
        self._allowed(asked, identity)
        covered = coverage.covering(
            [record.entry for record in present.records],
            identities,
            repository_id=repository.repository_id,
            branch=repository.branch,
            today=present.now.date(),
        )[identities.index(identity)]
        if covered:
            raise CoveredError(covered.id)
        count = asked.scanned.count if asked.scanned else len(coverage.results_at(identity, identities))
        scope = _mark_of(identity, count)
        record = self._new_record(asked.type, repository.repository_id, scope, asked.reason, actor, present)
        return self._create(record, present, actor, Action.MARK, remaining)

    def _listed_finding(self, finding_id: str, listed: Sequence[Listed]) -> tuple[Repository, Identity, list[Identity]]:
        """An active finding, with the identities of all those of its scan."""
        for each in listed:
            if each.finding.finding_id == finding_id and each.stream.repository_key in self._by_stream:
                identities = [other.finding.identity for other in listed if other.stream == each.stream]
                return self._by_stream[each.stream.repository_key], each.finding.identity, identities
        raise NotFoundError

    def _allowed(self, asked: MarkRequest, identity: Identity) -> None:
        secret = isinstance(identity, GitleaksIdentity)
        if asked.type is RecordType.REVOKED and not secret:
            raise InvalidRegistrationError({"mark": "format"})
        needed = secret and asked.type is RecordType.FALSE_POSITIVE
        if needed != asked.confirmed_not_real:
            raise InvalidRegistrationError({"confirmed_not_real": "required" if needed else "format"})

    # ------------------------------------------------------------ Change, withdraw, undo
    def change(
        self, record_id: str, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]
    ) -> Written:
        now = self._clock()
        asked = registration.change(body, now.date())
        record, present = self._shown_version(record_id, asked.version, marks=False)
        if len(record.changes) >= MAX_CHANGES:
            raise InvalidRegistrationError({"changes": "too_many"})
        after = self._next(record, actor, present, Action.CHANGE, last_day=asked.last_day, reason=asked.reason)
        return self._replace(record, after, present, actor, Action.CHANGE, remaining)

    def withdraw(
        self, record_id: str, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]
    ) -> Written:
        return self._end(record_id, body, actor, remaining, Action.WITHDRAW)

    def undo(self, record_id: str, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]) -> Written:
        return self._end(record_id, body, actor, remaining, Action.UNDO)

    def _end(
        self,
        record_id: str,
        body: Mapping[str, object],
        actor: Actor,
        remaining: Callable[[], float],
        action: Action,
    ) -> Written:
        shown = registration.version(body)
        record, present = self._shown_version(record_id, shown, marks=action is Action.UNDO)
        after = self._next(record, actor, present, action)
        after = replace(after, ended_at=present.now, ended_by=after.updated_by)
        return self._replace(record, after, present, actor, action, remaining)

    def _shown_version(self, record_id: str, version: str, *, marks: bool) -> tuple[ExceptionRecord, _Present]:
        """The record, if it is still in force and as it was shown. Marks and exceptions have their own routes."""
        present = self._present()
        record = next((each for each in present.records if each.id == record_id), None)
        if record is None or (record.type.result is not Result.ACCEPTED) != marks:
            raise NotFoundError
        if str(record.version) != version or record.state(present.now.date()) is not RecordState.IN_FORCE:
            raise ChangedError(self._show(record, present.records, present))
        return record, present

    def _next(
        self,
        record: ExceptionRecord,
        actor: Actor,
        present: _Present,
        action: Action,
        **changed: object,
    ) -> ExceptionRecord:
        after = replace(record, **changed)  # type: ignore[arg-type]
        return replace(
            after,
            version=record.version + 1,
            updated_at=present.now,
            updated_by=creator_of(actor.user_name),
            changes=(*record.changes, Revision(present.now, action, after.last_day)),
        )

    # ------------------------------------------------------------ The write
    def _present(self) -> _Present:
        records = self._store.all()
        listed = list(self._findings.listed(solved=False))
        return _Present(self._clock(), records, listed)

    def _matched(self, record: ExceptionRecord, listed: Sequence[Listed]) -> set[str]:
        """The active findings that the scope of `record` names."""
        repository = self._by_id[record.repository_id]
        own = [each for each in listed if each.stream.repository_key == repository.stream_key]
        found = coverage.matching(
            [record.entry],
            [each.finding.identity for each in own],
            repository_id=repository.repository_id,
            branch=repository.branch,
        )
        return {each.finding.finding_id for each, entries in zip(own, found, strict=True) if entries}

    def _new_record(
        self,
        type_: RecordType,
        repository_id: int,
        scope: Match,
        reason: str,
        actor: Actor,
        present: _Present,
        asked: Registration | None = None,
    ) -> ExceptionRecord:
        # The count is not part of the place: two marks of one place compete for the same key.
        place = {name: value for name, value in values_of(scope).items() if name != "count"}
        digest = hashlib.sha256(json.dumps(place, sort_keys=True).encode()).hexdigest()[:32]
        prefix = f"{repository_id}#{type_.value if asked else 'mark'}#{digest}#"
        taken = [int(each.key.removeprefix(prefix)) for each in present.records if each.key.startswith(prefix)]
        last_day = asked.last_day if asked else None
        action = Action.REGISTER if asked else Action.MARK
        return ExceptionRecord(
            id=self._new_id(),
            key=f"{prefix}{max(taken, default=0) + 1:04d}",
            repository_id=repository_id,
            type=type_,
            scope=scope,
            reason=reason,
            created_at=present.now,
            created_by=creator_of(actor.user_name),
            last_day=last_day,
            changes=(Revision(present.now, action, last_day),),
        )

    def _create(
        self,
        record: ExceptionRecord,
        present: _Present,
        actor: Actor,
        action: Action,
        remaining: Callable[[], float],
    ) -> Written:
        operation = Operation(self._new_id(), action, present.now, actor, None, record)
        sent = self._steps.run(
            operation, lambda: self._store.create(record), lambda _: self._store.find(record.key) == record, remaining
        )
        if sent is None:
            # Refused: somebody registered the same while this one was being decided.
            other = self._equal(record.type, record.repository_id, record.scope, self._store.all(), present.now)
            if other is None:
                raise UnavailableError
            raise DuplicateError(other)
        return Written(self._show(record, [*present.records, record], present), sent)

    def _replace(
        self,
        before: ExceptionRecord,
        after: ExceptionRecord,
        present: _Present,
        actor: Actor,
        action: Action,
        remaining: Callable[[], float],
    ) -> Written:
        operation = Operation(self._new_id(), action, present.now, actor, before, after)
        today = present.now.date().isoformat()
        sent = self._steps.run(
            operation,
            lambda: self._store.replace(after, before.version, today),
            lambda _: self._store.find(after.key) == after,
            remaining,
        )
        records = [after if each.id == after.id else each for each in present.records]
        if sent is None:
            now = self._store.find(before.key)
            if now is None or now == before:
                raise UnavailableError
            raise ChangedError(self._show(now, [now if e.id == now.id else e for e in present.records], present))
        return Written(self._show(after, records, present), sent)

    def _show(self, record: ExceptionRecord, records: Sequence[ExceptionRecord], present: _Present) -> ShownException:
        assessed = self._read_findings.active(records, present.now, present.listed)
        return shown_exception(record, self._by_id, self._private_names, assessed, present.now)


def _mark_of(identity: CheckovIdentity | PipAuditIdentity | GitleaksIdentity, count: int) -> Match:
    match identity:
        case CheckovIdentity():
            return CheckovMark(identity.rule, identity.file, identity.resource, count)
        case PipAuditIdentity():
            return PipAuditMark(identity.file, identity.package, identity.identifiers)
        case GitleaksIdentity():
            return GitleaksMark(identity.rule, identity.file, identity.first_commit, identity.origin_line, count)
