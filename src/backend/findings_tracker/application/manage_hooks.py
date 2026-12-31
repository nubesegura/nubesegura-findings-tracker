"""Register, change and withdraw the exceptions of the hooks (design-hooks 5.3). Their table has one item for each
key, so a registration goes over an expired one, and a withdrawal deletes."""

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Protocol

from findings_tracker.application.manage_exceptions import (
    Actor,
    AuditWriter,
    ChangedError,
    DuplicateError,
    Notice,
    Operation,
    UnavailableError,
    WriteSteps,
    Written,
)
from findings_tracker.application.read_exceptions import shown_hook
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.domain import registration
from findings_tracker.domain.exception_record import Action, RecordState
from findings_tracker.domain.hook_exceptions import HookControl, HookRecord, looks_nested, new_record
from findings_tracker.domain.registration import HookChange, creator_of

# The stack is stored with the name that was written; the hooks look up a nested one without its ending.
NESTED_NAME = "nested_stack_name"


class HookStore(Protocol):
    """Reads and one attempt for each conditional write, with the errors of `Store`. A write applies only over the
    record that was shown, or over none."""

    def all(self) -> Sequence[HookRecord]: ...

    def find(self, account_id: str, exception_key: str) -> HookRecord | None: ...

    def put(self, record: HookRecord, shown: HookRecord | None, not_before: str | None) -> None:
        """With `not_before`, only if the stored last day is that day or later."""

    def delete(self, shown: HookRecord) -> None: ...


class ManageHooks:
    def __init__(
        self,
        store: HookStore,
        controls: Mapping[str, HookControl],
        audit: AuditWriter,
        notice: Notice,
        clock: Callable[[], datetime],
        new_id: Callable[[], str],
        report: Callable[[str], None],
    ) -> None:
        self._store = store
        self._controls = controls
        self._steps = WriteSteps(audit, notice, report)
        self._clock = clock
        self._new_id = new_id

    def register(self, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]) -> Written:
        now = self._clock()
        asked = registration.hook_registration(body, self._controls, now.date())
        author = creator_of(actor.user_name)
        record = new_record(asked.account_id, asked.key, asked.reason, asked.last_day, author, now)
        present = self._find(record)
        if present:
            self._refuse_over(present, now)
        operation = Operation(self._new_id(), Action.REGISTER, now, actor, present, record)
        sent = self._steps.run(
            operation,
            lambda: self._store.put(record, present, None),
            lambda _: self._is_stored(record),
            remaining,
        )
        if sent is None:
            other = self._find(record)
            if other:
                self._refuse_over(other, now)
            raise UnavailableError
        warning = NESTED_NAME if looks_nested(asked.key.stack_name) else None
        return Written(shown_hook(record, now, self._controls), sent, warning)

    def change(
        self, record_id: str, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]
    ) -> Written:
        now = self._clock()
        asked = registration.hook_change(body, record_id, now.date())
        before = self._shown(asked, now)
        key = before.key_parts
        if before.state(now.date(), self._controls) is not RecordState.IN_FORCE or key is None:
            raise ChangedError(shown_hook(before, now, self._controls))
        author = creator_of(actor.user_name)
        after = new_record(before.account_id, key, asked.reason, asked.last_day, author, now)
        operation = Operation(self._new_id(), Action.CHANGE, now, actor, before, after)
        sent = self._steps.run(
            operation,
            lambda: self._store.put(after, before, now.date().isoformat()),
            lambda _: self._is_stored(after),
            remaining,
        )
        if sent is None:
            self._refused(before, now)
        return Written(shown_hook(after, now, self._controls), bool(sent))

    def withdraw(
        self, record_id: str, body: Mapping[str, object], actor: Actor, remaining: Callable[[], float]
    ) -> Written:
        now = self._clock()
        before = self._shown(registration.hook_withdrawal(body, record_id), now)
        operation = Operation(self._new_id(), Action.WITHDRAW, now, actor, before, None)
        sent = self._steps.run(
            operation,
            lambda: self._store.delete(before),
            # Gone after a lost answer: done. Gone after a failed condition: somebody else removed it.
            lambda refused: not refused and self._find(before) is None,
            remaining,
        )
        if sent is None:
            self._refused(before, now)
        return Written(shown_hook(before, now, self._controls, RecordState.WITHDRAWN), bool(sent))

    def _refuse_over(self, present: HookRecord, now: datetime) -> None:
        """A registration goes only over nothing or an expired record."""
        state = present.state(now.date(), self._controls)
        if state is not RecordState.EXPIRED:
            raise DuplicateError(present, state)

    def _find(self, record: HookRecord) -> HookRecord | None:
        return self._store.find(record.account_id, record.exception_key)

    def _is_stored(self, record: HookRecord) -> bool:
        found = self._find(record)
        return found is not None and found.version == record.version

    def _shown(self, asked: HookChange, now: datetime) -> HookRecord:
        """The record, if it is still as it was shown."""
        record = self._store.find(asked.account_id, asked.exception_key)
        if record is None:
            raise NotFoundError
        if record.version != asked.version:
            raise ChangedError(shown_hook(record, now, self._controls))
        return record

    def _refused(self, before: HookRecord, now: datetime) -> None:
        """Say why the database refused a write over `before`."""
        present = self._find(before)
        if present is None:
            raise NotFoundError
        if present.version == before.version:
            raise UnavailableError
        raise ChangedError(shown_hook(present, now, self._controls))
