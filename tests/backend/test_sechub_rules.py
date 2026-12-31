"""The history of the Security Hub failures and the state of the accounts (design of spec 006, section 5)."""

import itertools
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from findings_tracker.domain import sechub_accounts as accounts
from findings_tracker.domain import sechub_rules as rules
from findings_tracker.domain.sechub_report import (
    CoverageRow,
    DetailReport,
    Reason,
    Row,
    RowState,
    SechubSeverity,
    parse_detail,
    parse_list,
)
from findings_tracker.domain.sechub_rules import Cause, EventType, FailedReading, Finding, SourceState, Status

SAMPLES = Path(__file__).parents[2] / "samples/sechub"
START = datetime(2026, 1, 1, 11, tzinfo=UTC)
ACCOUNT = "000000000000"
F, S, N, C, R = "fails", "suppressed", "not_evaluated", "complies", "no_resources"


def day(number: int) -> datetime:
    return START + timedelta(days=number - 1)


def row(
    state: str = F,
    resource: str = "demo-bucket",
    severity: SechubSeverity = SechubSeverity.CRITICAL,
    suppressed: bool = False,
    repo: str | None = "demo-api",
) -> Row:
    suppressed = suppressed or state == S
    return Row(
        ACCOUNT,
        "demo-account",
        "us-east-2",
        "S3.8",
        "demo title",
        severity if state in (F, S) else SechubSeverity.INFORMATIONAL,
        RowState(F if state == S else state),
        suppressed,
        "AwsS3Bucket",
        resource,
        START,
        None,
        repo,
    )


def covered(state: str, missing: bool = False, control: str = "S3.8", account: str = ACCOUNT) -> CoverageRow:
    return CoverageRow(account, "demo-account", "us-east-2", control, RowState(state), missing)


class History:
    """Applies the plans as the table would."""

    def __init__(self) -> None:
        self.findings: dict[rules.Identity, Finding] = {}
        self.events: list[tuple[str, EventType, int, Cause | None]] = []
        self.mark: datetime | None = None
        self._ids = itertools.count(1)

    def plan(self, report: DetailReport) -> tuple[rules.Change, ...]:
        changes = rules.plan_findings(
            report, self.findings.values(), last_report_at=self.mark, new_id=lambda: f"demo-{next(self._ids)}"
        )
        for change in changes:
            assert change.previous == self.findings.get(change.finding.identity)
            self.findings[change.finding.identity] = change.finding
            self.events += [(e.finding_id, e.type, e.at.day, e.cause) for e in change.events]
        return changes

    def read(self, number: int, *rows: Row, coverage: tuple[CoverageRow, ...] = ()) -> None:
        self.plan(DetailReport(f"run-{number:02d}", day(number), rows, coverage))
        self.mark = day(number)

    @property
    def one(self) -> Finding:
        (finding,) = self.findings.values()
        return finding

    @property
    def types(self) -> list[EventType]:
        return [event[1] for event in self.events]


E = EventType
# The table of section 5: what was known, the row of the new report, and what follows.
CELLS = [
    (None, F, Status.OPEN, [E.OPENED]),
    (None, S, Status.SUPPRESSED, [E.OPENED, E.SUPPRESSED]),
    (None, N, None, []),
    (None, C, None, []),
    (None, R, None, []),
    (F, F, Status.OPEN, []),
    (F, S, Status.SUPPRESSED, [E.SUPPRESSED]),
    (F, N, Status.OPEN, [E.NOT_EVALUATED]),
    (F, C, Status.SOLVED, [E.SOLVED]),
    (F, R, Status.SOLVED, [E.SOLVED]),
    (S, F, Status.OPEN, [E.SUPPRESSION_ENDED]),
    (S, S, Status.SUPPRESSED, []),
    (S, N, Status.SUPPRESSED, [E.NOT_EVALUATED]),
    (S, C, Status.SOLVED, [E.SOLVED]),
    (S, R, Status.SOLVED, [E.SOLVED]),
    ("solved", F, Status.REOPENED, [E.REOPENED]),
    ("solved", S, Status.SUPPRESSED, [E.REOPENED, E.SUPPRESSED]),
    ("solved", N, Status.SOLVED, []),
    ("solved", C, Status.SOLVED, []),
    ("solved", R, Status.SOLVED, []),
]


@pytest.mark.parametrize(("known", "then", "status", "events"), CELLS)
def test_each_cell_of_the_table(known: str | None, then: str, status: Status | None, events: list[EventType]) -> None:
    history = History()
    if known:
        history.read(1, row(S if known == S else F))
    if known == "solved":
        history.read(2, row(C))
    before = len(history.events)
    history.read(3, row(then))
    assert (history.one.status if history.findings else None) is status
    assert history.types[before:] == events
    if history.findings:
        assert history.one.severity is SechubSeverity.CRITICAL
        assert history.one.title == "demo title"
    if then in (C, R) and events:
        assert history.events[-1][3] is (Cause.COMPLIES if then == C else Cause.NOT_REPORTED)


@pytest.mark.parametrize(
    ("coverage", "solved"),
    [((F,), True), ((C,), True), ((R,), True), ((N,), False), ((), False)],
)
def test_an_absent_resource_is_solved_only_with_proof(coverage: tuple[str, ...], solved: bool) -> None:
    history = History()
    history.read(1, row())
    history.read(2, row(C, "demo-other"))
    history.read(3, coverage=tuple(covered(state) for state in coverage))
    assert (history.one.status is Status.SOLVED) is solved
    # The same answer for a finding that was not evaluated since the report that lost it.
    assert history.one.not_evaluated_since == (None if solved else day(2))
    assert history.one.last_seen == day(1)


@pytest.mark.parametrize(("other", "solved"), [(C, True), (N, False), (F, True)])
def test_when_every_row_of_a_control_is_suppressed_they_prove_it(other: str, solved: bool) -> None:
    history = History()
    history.read(1, row())
    history.read(2, row(other, "demo-other", suppressed=True), coverage=(covered(N),))
    assert (history.findings[rules.identity_of(row())].status is Status.SOLVED) is solved


def test_one_row_for_each_resource() -> None:
    history = History()
    history.read(1, row(C), row(S, severity=SechubSeverity.CRITICAL), row(F, severity=SechubSeverity.LOW), row(N))
    assert (history.one.status, history.one.severity) == (Status.OPEN, SechubSeverity.LOW)
    history.read(2, row(F, severity=SechubSeverity.MEDIUM), row(F, severity=SechubSeverity.HIGH), row(C))
    assert (history.one.status, history.one.severity) == (Status.OPEN, SechubSeverity.HIGH)
    history.read(3, row(C), row(S))
    assert history.one.status is Status.SUPPRESSED
    history.read(4, row(C), row(N))
    assert history.one.status is Status.SUPPRESSED


def test_the_days_of_a_suppression_do_not_count() -> None:
    history = History()
    history.read(1, row())
    history.read(5, row(S))
    assert rules.days_left(history.one, day(30)) == 3
    assert not rules.is_overdue(history.one, day(30))
    history.read(20, row())
    assert rules.days_open(history.one, day(20)) == 4
    assert rules.days_left(history.one, day(20)) == 3
    assert not rules.is_overdue(history.one, day(23))
    assert rules.is_overdue(history.one, day(24))


def test_a_solved_finding_stops_counting_and_a_reopened_one_starts_again() -> None:
    history = History()
    history.read(1, row())
    history.read(3, row(S))
    history.read(9, row(C))
    assert rules.days_open(history.one, day(40)) == 2
    assert rules.days_left(history.one, day(40)) is None
    history.read(10, row())
    assert (history.one.opened_at, history.one.open_since) == (day(1), day(10))
    assert rules.days_left(history.one, day(10)) == 7
    history.read(11, row(S))
    history.read(12, row())
    assert history.one.status is Status.REOPENED
    history.read(13, row(C))
    assert rules.days_open(history.one, day(40)) == 2


def test_only_critical_and_high_have_a_deadline() -> None:
    history = History()
    history.read(1, row(severity=SechubSeverity.HIGH))
    assert rules.days_left(history.one, day(1)) == 30
    history.read(2, row(severity=SechubSeverity.INFORMATIONAL))
    assert rules.days_left(history.one, day(2)) is None
    assert not rules.is_overdue(history.one, day(90))


def test_not_evaluated_keeps_its_first_date_until_it_is_evaluated() -> None:
    history = History()
    history.read(1, row())
    history.read(2, row())
    history.read(3, row(N))
    history.read(4)
    assert (history.one.not_evaluated_since, history.one.last_seen) == (day(3), day(2))
    history.read(5, row())
    assert history.one.not_evaluated_since is None
    assert history.one.last_seen is None
    assert history.types == [E.OPENED, E.NOT_EVALUATED, E.EVALUATED_AGAIN]


def test_the_repository_is_that_of_the_last_report_that_has_the_finding() -> None:
    history = History()
    history.read(1, row(resource="demo\x00bucket", repo=None))
    assert (history.one.repo_name, history.one.resource_id) == (None, "demo\ufffdbucket")
    history.read(2, row(resource="demo\x00bucket", repo="demo-web"))
    assert history.one.repo_name == "demo-web"
    history.read(3)
    assert history.one.repo_name == "demo-web"
    history.read(4, row(resource="demo\x00bucket", repo=None))
    assert history.one.repo_name is None


def test_a_reading_that_stopped_half_way_ends_the_same() -> None:
    history = History()
    history.read(1, row(), row(resource="demo-other"))
    report = DetailReport("run-02", day(2), (row(C), row(S, "demo-other"), row(resource="demo-new")), ())
    changes = history.plan(report)
    assert [change.events[0].number for change in changes] == [1, 1, 1]
    assert history.plan(report) == ()


def test_the_story_of_the_samples() -> None:
    history = History()
    listed = parse_list((SAMPLES / "totals.json").read_bytes(), now=day(5))
    for number, each in enumerate(listed, 1):
        report = parse_detail((SAMPLES / f"day{number}.json").read_bytes(), each)
        history.plan(report)
        history.mark = report.at
    found = {finding.resource_id: finding for finding in history.findings.values()}
    assert {name: finding.status for name, finding in found.items()} == {
        "demo-public-bucket": Status.REOPENED,
        "demo-web-bucket": Status.SOLVED,
        "demo-default-sg": Status.OPEN,
        "demo-logs": Status.SOLVED,
        "demo-database": Status.SOLVED,
    }


def test_reports_later_than_the_mark_and_not_earlier_than_the_pending_one() -> None:
    listed = parse_list((SAMPLES / "totals.json").read_bytes(), now=day(5))
    ids = [each.run_id for each in listed]

    def chosen(state: SourceState) -> list[str]:
        return [each.run_id for each in rules.to_process(reversed(listed), state)]

    assert chosen(SourceState()) == ids
    assert chosen(SourceState(last_run_id=ids[1])) == ids[2:]
    assert chosen(SourceState(last_run_id=ids[0], pending=ids[2])) == ids[2:]
    assert chosen(SourceState(last_run_id=ids[3])) == []


def test_which_failed_reading_is_shown() -> None:
    of_list = FailedReading(Reason.NOT_VALID, day(3))
    late = FailedReading(Reason.TOO_LARGE, day(3), "run-03")
    assert rules.shown_failure(SourceState(last_run_id="run-09", failure=of_list)) == of_list
    assert rules.shown_failure(SourceState(last_run_id="run-02", failure=late)) == late
    assert rules.shown_failure(SourceState(last_run_id="run-04", failure=late)) is None
    assert (of_list.source, late.source) == (rules.FailedSource.LIST, rules.FailedSource.REPORT)
    assert not rules.is_old(day(1), day(1) + timedelta(hours=26))
    assert rules.is_old(day(1), day(1) + timedelta(hours=26, seconds=1))


def stored(report: DetailReport, known: tuple[accounts.Account, ...] = ()) -> list[accounts.Account]:
    return accounts.plan_accounts(report, known, new_ref=lambda: "demo-ref")


def test_controls_not_evaluated_and_accounts_that_left() -> None:
    gone = "000000000001"
    coverage = (
        covered(N, control="EC2.2"),
        covered(N, control="S3.8"),
        covered(N, missing=True, control="RDS.2"),
        covered(N, missing=True, account=gone),
    )
    report = DetailReport("run-01", day(1), (row(S),), coverage)
    (account,) = stored(report)
    assert (account.account_id, account.ref, account.controls_not_evaluated) == (ACCOUNT, "demo-ref", 2)
    known = replace(account, ref="demo-kept")
    assert stored(report, (known,))[0].ref == "demo-kept"


def test_a_control_that_left_security_hub_proves_nothing() -> None:
    history = History()
    history.read(1, row(F))
    report = DetailReport("run-02", day(2), (row(C, resource="demo-other"),), (covered(C, missing=True),))
    assert rules.proven_controls(report) == frozenset()


def test_a_name_that_is_the_number_is_not_shown() -> None:
    account = accounts.Account(ACCOUNT, ACCOUNT, "demo-ref", day(1), 0)
    assert (account.shown_name, account.id_ending) == (None, "0000")
    assert replace(account, name="demo-account").shown_name == "demo-account"


State = accounts.AccountState
FAILED = FailedReading(Reason.UNREADABLE, day(3))


@pytest.mark.parametrize(
    ("finding", "source", "expected"),
    [
        (F, SourceState(last_report_at=day(3), failure=FAILED), State.WITH_FINDINGS),
        (S, SourceState(last_report_at=day(1), failure=FAILED), State.SCAN_FAILED),
        (S, SourceState(), State.NOT_SCANNED),
        (None, SourceState(last_report_at=day(3)), State.NOT_SCANNED),
        (S, SourceState(last_report_at=day(1)), State.NO_OPEN_FINDINGS),
        (C, SourceState(last_report_at=day(1)), State.NO_FINDINGS),
    ],
)
def test_the_state_of_an_account(finding: str | None, source: SourceState, expected: accounts.AccountState) -> None:
    history = History()
    if finding:
        history.read(1, row(S if finding == S else F))
    if finding == C:
        history.read(2, row(C))
    account = accounts.Account(ACCOUNT, "demo-account", "demo-ref", day(1), 4)
    summary = accounts.summarize(account, history.findings.values(), source)
    assert summary.state is expected
    assert summary.open_by_severity[SechubSeverity.CRITICAL] == (finding == F)
    assert summary.suppressed == (finding == S)
    last = source.last_report_at
    assert summary.controls_not_evaluated == (4 if last and last <= day(1) else None)


def test_accounts_come_by_state_then_severity_then_name() -> None:
    def summary(name: str, state: accounts.AccountState, high: int = 0) -> accounts.AccountSummary:
        counts = {severity: 0 for severity in SechubSeverity} | {SechubSeverity.HIGH: high}
        return accounts.AccountSummary(accounts.Account(ACCOUNT, name, name, day(1), 0), state, counts, 0, 0)

    given = [
        summary("demo-a", State.NO_FINDINGS),
        summary("demo-c", State.WITH_FINDINGS, 1),
        summary("demo-b", State.WITH_FINDINGS, 1),
        summary("demo-d", State.WITH_FINDINGS, 2),
    ]
    assert [each.account.name for each in accounts.in_order(given)] == ["demo-d", "demo-b", "demo-c", "demo-a"]
