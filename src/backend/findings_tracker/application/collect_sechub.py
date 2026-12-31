"""One reading of the Security Hub report of the other project: what is new in its list goes into the history (design
of spec 006, section 3).

Safe to repeat and to run twice at once. A report is reserved in the state of the source before its findings are read;
every write names the version of that state, so of two readings only the one that wrote it last goes on. A reading
that stops half way leaves the report reserved: the next one skips what it had written and closes it.

Accounts move with the mark, in the closing transaction. The one exception is an account that was never stored: it goes
with its first finding, so that no finding is left without its account, and its open findings are written first, so that
it is not shown without them.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from findings_tracker.domain.sechub_accounts import Account, plan_accounts
from findings_tracker.domain.sechub_report import (
    DetailReport,
    ListedReport,
    Reason,
    SechubError,
    parse_detail,
    parse_list,
)
from findings_tracker.domain.sechub_rules import (
    Change,
    FailedReading,
    Finding,
    SourceState,
    plan_findings,
    to_process,
)

# With less time left, no other report is started.
MIN_REMAINING_MS = 60_000


class SupersededError(Exception):
    """Another reading wrote the state of the source since it was read: that one goes on."""


class SourceReports(Protocol):
    """The files of the other project. Both raise `SechubError` for what cannot be used and `StoreUnavailableError`
    for what can work later."""

    def listing(self) -> bytes: ...

    def detail(self, listed: ListedReport) -> bytes: ...


@dataclass(frozen=True)
class Write:
    """One finding with its events, and its account if nobody has stored it: they share a transaction."""

    change: Change
    account: Account | None = None


class SechubStore(Protocol):
    """The table of this source. Its reads are consistent. A write raises `SupersededError` when the version of the
    state is not the one it names."""

    def source(self) -> SourceState: ...

    def accounts(self) -> Sequence[Account]: ...

    def findings(self) -> Sequence[Finding]: ...

    def save_source(self, state: SourceState) -> None:
        """Only over the version before `state.version`."""

    def write_findings(self, version: int, writes: Sequence[Write]) -> None:
        """Only while the state has `version`."""

    def close(self, state: SourceState, accounts: Sequence[Account]) -> None:
        """The accounts and the state that moves the mark, the state as in `save_source`."""


class Result(StrEnum):
    PROCESSED = "processed"
    FAILED = "failed"
    UP_TO_DATE = "up_to_date"
    DEFERRED = "deferred"
    SUPERSEDED = "superseded"


@dataclass(frozen=True)
class Outcome:
    result: Result
    run_id: str | None = None
    reason: Reason | None = None
    changes: int | None = None


Note = Callable[[Outcome], None]


class CollectSechub:
    def __init__(
        self, reports: SourceReports, store: SechubStore, clock: Callable[[], datetime], new_id: Callable[[], str]
    ) -> None:
        self._reports = reports
        self._store = store
        self._clock = clock
        self._new_id = new_id

    def __call__(self, remaining_ms: Callable[[], int], note: Note) -> bool:
        """`True` when a failed reading was recorded: the invocation has to end with an error."""
        failed: list[Outcome] = []

        def told(outcome: Outcome) -> None:
            if outcome.result is Result.FAILED:
                failed.append(outcome)
            note(outcome)

        try:
            self._read(remaining_ms, told)
        except SupersededError:
            note(Outcome(Result.SUPERSEDED))
        return bool(failed)

    def _read(self, remaining_ms: Callable[[], int], note: Note) -> None:
        # The state before the list: a list older than the state could not be told apart from the current one.
        state = self._store.source()
        try:
            listed = parse_list(self._reports.listing(), now=self._clock())
        except SechubError as error:
            self._save(state, failure=FailedReading(error.reason, self._clock()))
            note(Outcome(Result.FAILED, reason=error.reason))
            return
        if state.failure and state.failure.run_id is None:
            state = self._save(state, failure=None)
        reports = to_process(listed, state)
        if not reports:
            note(Outcome(Result.UP_TO_DATE))
        for report in reports:
            if remaining_ms() < MIN_REMAINING_MS:
                note(Outcome(Result.DEFERRED, report.run_id))
                return
            try:
                detail = parse_detail(self._reports.detail(report), report)
            except SechubError as error:
                state = self._save(state, failure=FailedReading(error.reason, report.at, report.run_id))
                note(Outcome(Result.FAILED, report.run_id, error.reason))
                continue
            state, changes = self._process(state, detail)
            note(Outcome(Result.PROCESSED, report.run_id, changes=changes))

    def _save(self, state: SourceState, *, failure: FailedReading | None) -> SourceState:
        saved = replace(state, version=state.version + 1, failure=failure)
        self._store.save_source(saved)
        return saved

    def _process(self, state: SourceState, report: DetailReport) -> tuple[SourceState, int]:
        reserved = replace(state, version=state.version + 1, pending=report.run_id)
        self._store.save_source(reserved)
        accounts = self._store.accounts()
        changes = plan_findings(
            report, self._store.findings(), last_report_at=state.last_report_at, new_id=self._new_id
        )
        planned = plan_accounts(report, accounts, new_ref=self._new_id)
        known = {account.account_id for account in accounts}
        unstored = {account.account_id: account for account in planned if account.account_id not in known}
        writes = [
            Write(change, unstored.pop(change.finding.identity.account_id, None))
            for change in sorted(changes, key=lambda each: not each.finding.is_open)
        ]
        self._store.write_findings(reserved.version, writes)
        stored = {write.account.account_id for write in writes if write.account}
        closed = replace(
            reserved, version=reserved.version + 1, pending=None, last_run_id=report.run_id, last_report_at=report.at
        )
        self._store.close(closed, [account for account in planned if account.account_id not in stored])
        return closed, len(changes)
