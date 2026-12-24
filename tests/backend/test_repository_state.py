"""The state of a repository and the order of the list (criteria 3.1 to 3.4, A9, A10, A17)."""

from datetime import UTC, datetime, timedelta

import pytest

from findings_tracker.domain.history import Outcome, ScanRecord
from findings_tracker.domain.report import FailureReason, ScanOrder, Severity, Tool
from findings_tracker.domain.repository_state import (
    RepositoryState,
    RepositoryStatus,
    ToolHistory,
    ToolState,
    list_order,
    repository_status,
)

NOW = datetime(2030, 3, 31, 0, 30, tzinfo=UTC)
EXPECTED = frozenset({Tool.CHECKOV, Tool.GITLEAKS})


def scanned(days_ago: int = 0, failed: bool = False, open_findings: int = 0) -> ToolHistory:
    at = NOW - timedelta(days=days_ago)
    outcome, reason = (Outcome.FAILED, FailureReason.TIMEOUT) if failed else (Outcome.PROCESSED, None)
    scan = ScanRecord(ScanOrder(1, 1, 1), at, "a" * 40, None, outcome, reason)
    return ToolHistory(scan, at - timedelta(days=7) if failed else at, {Severity.HIGH: open_findings})


@pytest.mark.parametrize(
    ("checkov", "gitleaks", "state"),
    [
        (scanned(open_findings=1), None, RepositoryState.WITH_FINDINGS),
        (scanned(failed=True, open_findings=1), scanned(), RepositoryState.WITH_FINDINGS),
        (scanned(failed=True), None, RepositoryState.SCAN_FAILED),
        (scanned(), None, RepositoryState.NOT_SCANNED),
        (None, None, RepositoryState.NOT_SCANNED),
        (scanned(), scanned(), RepositoryState.NO_FINDINGS),
    ],
)
def test_the_state_is_the_first_that_applies(
    checkov: ToolHistory | None, gitleaks: ToolHistory | None, state: RepositoryState
) -> None:
    histories = {tool: found for tool, found in ((Tool.CHECKOV, checkov), (Tool.GITLEAKS, gitleaks)) if found}

    status = repository_status(EXPECTED, histories, NOW)

    assert status.state is state
    assert [each.tool for each in status.tools] == [Tool.CHECKOV, Tool.GITLEAKS]


def test_a_failed_scan_keeps_the_date_of_the_last_good_one() -> None:
    status = repository_status(frozenset({Tool.CHECKOV}), {Tool.CHECKOV: scanned(failed=True)}, NOW).tools[0]

    assert (status.state, status.last_success_at) == (ToolState.FAILED, NOW - timedelta(days=7))


@pytest.mark.parametrize(("days", "warning"), [(30, None), (31, 31)])
def test_a_scan_is_old_after_30_days(days: int, warning: int | None) -> None:
    status = repository_status(EXPECTED, {Tool.CHECKOV: scanned(days), Tool.GITLEAKS: scanned()}, NOW)

    assert [each.old_by_days for each in status.tools] == [warning, None]


def test_the_list_goes_from_the_most_severe_to_the_clean_ones() -> None:
    def status(state: RepositoryState, **counts: int) -> RepositoryStatus:
        return RepositoryStatus(state, {Severity(name): count for name, count in counts.items()}, ())

    ordered = [
        status(RepositoryState.WITH_FINDINGS, critical=1),
        status(RepositoryState.WITH_FINDINGS, high=9),
        status(RepositoryState.WITH_FINDINGS, high=1),
        status(RepositoryState.SCAN_FAILED),
        status(RepositoryState.NOT_SCANNED),
        status(RepositoryState.NO_FINDINGS),
    ]

    assert sorted(reversed(ordered), key=list_order) == ordered
