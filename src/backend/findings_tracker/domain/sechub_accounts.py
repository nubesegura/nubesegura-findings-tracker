"""The accounts of the Security Hub reports and their state (design of spec 006, section 5; requirements 4.2, 4.3)."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from findings_tracker.domain.sechub_report import DetailReport, RowState, SechubSeverity, clean
from findings_tracker.domain.sechub_rules import Finding, SourceState, Status, shown_failure


class AccountState(StrEnum):
    """In the order of 4.2: the first that applies, and the order of the list."""

    WITH_FINDINGS = "with_findings"
    SCAN_FAILED = "scan_failed"
    NOT_SCANNED = "not_scanned"
    NO_OPEN_FINDINGS = "no_open_findings"
    NO_FINDINGS = "no_findings"


@dataclass(frozen=True)
class Account:
    account_id: str
    name: str
    # Random: what an address carries instead of the account number.
    ref: str
    # The last report that had the account.
    last_report_at: datetime
    # Of that report.
    controls_not_evaluated: int

    @property
    def shown_name(self) -> str | None:
        """`None` when the source had no name and gave the number, which is not shown whole."""
        return None if self.name == self.account_id else self.name

    @property
    def id_ending(self) -> str:
        return self.account_id[-4:]


@dataclass(frozen=True)
class AccountSummary:
    account: Account
    state: AccountState
    open_by_severity: Mapping[SechubSeverity, int]
    suppressed: int
    # `None` when the account is not in the last report.
    controls_not_evaluated: int | None


def _names(report: DetailReport) -> dict[str, str]:
    """The accounts that are in the report: with a finding, or with a control that has not left Security Hub."""
    names = {covered.account_id: covered.account_name for covered in report.coverage if not covered.missing}
    return names | {row.account_id: row.account_name for row in report.rows}


def _not_evaluated(report: DetailReport, account_id: str) -> int:
    """Different controls not evaluated in some Region, without those whose rows are all suppressed."""
    suppressed: dict[tuple[str, str], bool] = {}
    for row in report.rows:
        if row.account_id == account_id:
            key = row.region, row.control_id
            suppressed[key] = suppressed.get(key, True) and row.suppressed
    return len(
        {
            covered.control_id
            for covered in report.coverage
            if covered.account_id == account_id
            and covered.state is RowState.NOT_EVALUATED
            and not suppressed.get((covered.region, covered.control_id), False)
        }
    )


def plan_accounts(report: DetailReport, accounts: Iterable[Account], *, new_ref: Callable[[], str]) -> list[Account]:
    """The accounts to write: those of the report, each with the `ref` that it had. The others stay as they are."""
    refs = {account.account_id: account.ref for account in accounts}
    return [
        Account(
            account_id,
            clean(name),
            refs.get(account_id) or new_ref(),
            report.at,
            _not_evaluated(report, account_id),
        )
        for account_id, name in sorted(_names(report).items())
    ]


def summarize(account: Account, findings: Iterable[Finding], source: SourceState) -> AccountSummary:
    """`findings` can be those of every account: only its own count."""
    own = [finding for finding in findings if finding.identity.account_id == account.account_id]
    opened = {severity: 0 for severity in SechubSeverity}
    for finding in own:
        if finding.is_open:
            opened[finding.severity] += 1
    suppressed = sum(finding.status is Status.SUPPRESSED for finding in own)
    # "Not earlier" and not "equal": a reading in progress writes accounts before it moves the mark.
    scanned = source.last_report_at is not None and account.last_report_at >= source.last_report_at
    if any(opened.values()):
        state = AccountState.WITH_FINDINGS
    elif shown_failure(source):
        state = AccountState.SCAN_FAILED
    elif not scanned:
        state = AccountState.NOT_SCANNED
    elif suppressed:
        state = AccountState.NO_OPEN_FINDINGS
    else:
        state = AccountState.NO_FINDINGS
    return AccountSummary(account, state, opened, suppressed, account.controls_not_evaluated if scanned else None)


def in_order(summaries: Iterable[AccountSummary]) -> list[AccountSummary]:
    """By state, then the most severe first, then by name."""
    states = list(AccountState)
    return sorted(
        summaries,
        key=lambda each: (
            states.index(each.state),
            [-each.open_by_severity[severity] for severity in SechubSeverity],
            (each.account.shown_name or "").casefold(),
            each.account.id_ending,
            each.account.ref,
        ),
    )
