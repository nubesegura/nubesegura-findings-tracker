"""The accounts and the failures of Security Hub, as the portal shows them (design of spec 006, sections 5 and 7).

The history is read whole and filtered here; the states, the days open and the deadlines are calculated when read.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from findings_tracker.application.read_findings import PAGE_SIZE
from findings_tracker.application.read_report import InvalidParameterError, NotFoundError
from findings_tracker.domain.sechub_accounts import Account, AccountSummary, in_order, summarize
from findings_tracker.domain.sechub_report import SechubSeverity
from findings_tracker.domain.sechub_rules import (
    Event,
    FailedReading,
    Finding,
    SourceState,
    Status,
    days_left,
    days_open,
    is_old,
    is_overdue,
    shown_failure,
)


class SechubStore(Protocol):
    """Every method raises StoreUnavailableError when the history cannot be read."""

    def source(self) -> SourceState: ...

    def accounts(self) -> Sequence[Account]: ...

    def findings(self) -> Sequence[Finding]:
        """Every finding, solved ones included."""

    def finding(self, finding_id: str) -> tuple[Finding, Sequence[Event]] | None:
        """One finding and its events, oldest first. The identifier has its form already."""


@dataclass(frozen=True)
class Filters:
    """Every condition that is given has to be met. Without a state: the open and reopened ones."""

    account_ref: str | None = None
    region: str | None = None
    control: str | None = None
    severity: SechubSeverity | None = None
    status: Status | None = None
    # The open and reopened ones that the last report did not evaluate.
    not_evaluated: bool = False


@dataclass(frozen=True)
class ShownAccount:
    """What is told about an account: never its whole number."""

    ref: str
    name: str | None
    id_ending: str


@dataclass(frozen=True)
class ShownFailure:
    finding: Finding
    account: ShownAccount
    days_open: int
    days_left: int | None
    overdue: bool


@dataclass(frozen=True)
class AccountsView:
    at: datetime
    # `None` until a report is processed.
    report_at: datetime | None
    old: bool
    failed_reading: FailedReading | None
    accounts: Sequence[AccountSummary]


@dataclass(frozen=True)
class FailurePage:
    at: datetime
    # Every failure that meets the filters, also those of other pages.
    total: int
    # Every value stored, whatever the filters.
    regions: Sequence[str]
    controls: Sequence[str]
    failures: Sequence[ShownFailure]
    # The place of each one, so that the answer can close the page before its end.
    positions: Sequence[str]
    next: str | None


@dataclass(frozen=True)
class FailureDetail:
    shown: ShownFailure
    last_seen: datetime
    events: Sequence[Event]


def _position(finding: Finding) -> str:
    """The place of a finding in the list: the most severe first and then the oldest."""
    rank = list(SechubSeverity).index(finding.severity) + 1
    return f"{rank}#{finding.open_since.isoformat(timespec='seconds')}#{finding.finding_id}"


def _meets(finding: Finding, filters: Filters, account_id: str | None) -> bool:
    if filters.not_evaluated:
        of_state = finding.is_open and finding.not_evaluated_since is not None
    else:
        of_state = finding.is_open if filters.status is None else finding.status is filters.status
    identity = finding.identity
    return (
        of_state
        and account_id in (None, identity.account_id)
        and filters.region in (None, identity.region)
        and filters.control in (None, identity.control_id)
        and filters.severity in (None, finding.severity)
    )


def _shown(finding: Finding, account: Account, now: datetime) -> ShownFailure:
    # The name is that of the last row of the finding; the number given as a name is not shown.
    name = None if finding.account_name == account.account_id else finding.account_name
    return ShownFailure(
        finding,
        ShownAccount(account.ref, name, account.id_ending),
        days_open(finding, now),
        days_left(finding, now),
        is_overdue(finding, now),
    )


class ReadFailures:
    def __init__(self, store: SechubStore, clock: Callable[[], datetime]) -> None:
        """`clock` gives the current time in UTC."""
        self._store = store
        self._clock = clock

    def accounts(self) -> AccountsView:
        now = self._clock()
        # A reading can be writing: it writes an account with or before its findings, and the mark last.
        source = self._store.source()
        findings = self._store.findings()
        summaries = [summarize(account, findings, source) for account in self._store.accounts()]
        report_at = source.last_report_at
        old = report_at is not None and is_old(report_at, now)
        return AccountsView(now, report_at, old, shown_failure(source), in_order(summaries))

    def page(self, filters: Filters, after: str | None = None) -> FailurePage:
        now = self._clock()
        findings = self._store.findings()
        accounts = self._accounts()
        account_id = None
        if filters.account_ref is not None:
            by_ref = {account.ref: account.account_id for account in accounts.values()}
            if filters.account_ref not in by_ref:
                raise InvalidParameterError
            account_id = by_ref[filters.account_ref]
        matches = sorted(
            ((_position(each), each) for each in findings if _meets(each, filters, account_id)),
            key=lambda match: match[0],
        )
        rest = [match for match in matches if after is None or match[0] > after]
        page = rest[:PAGE_SIZE]
        return FailurePage(
            now,
            len(matches),
            sorted({each.identity.region for each in findings}),
            sorted({each.identity.control_id for each in findings}),
            [_shown(each, accounts[each.identity.account_id], now) for _, each in page],
            [position for position, _ in page],
            page[-1][0] if len(rest) > PAGE_SIZE else None,
        )

    def detail(self, finding_id: str) -> FailureDetail:
        source = self._store.source()
        found = self._store.finding(finding_id)
        if found is None:
            raise NotFoundError
        finding, events = found
        account = self._accounts()[finding.identity.account_id]
        # Stored only when it stops being seen. A reading in progress can have opened it after the mark.
        last_seen = finding.last_seen or max(source.last_report_at or finding.open_since, finding.open_since)
        return FailureDetail(_shown(finding, account, self._clock()), last_seen, events)

    def _accounts(self) -> Mapping[str, Account]:
        return {account.account_id: account for account in self._store.accounts()}
