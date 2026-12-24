from typing import Literal

from findings_tracker.adapters.tools import read_scan
from findings_tracker.domain.identity import GitleaksIdentity
from findings_tracker.domain.report import GitleaksFinding, GitleaksReport, Severity


def row(commit: str, line: int, scan: Literal["history", "files"], value: int = 1) -> GitleaksFinding:
    return {
        "rule_id": "r",
        "file": "f",
        "line": line,
        "commit": commit,
        "first_commit": "a",
        "value": value,
        "scan": scan,
    }


def test_the_rows_of_both_scans_of_one_value_are_one_leak_of_the_history() -> None:
    report: GitleaksReport = {
        "schema_version": 1,
        "tool": "gitleaks",
        "tool_version": "8",
        "result": "ok",
        "targets": {"commits": 2, "files": 1},
        "findings": [row("a", 3, "history"), row("b", 5, "history"), row("b", 7, "files")],
        "exclusions": [],
    }
    [observation] = read_scan(report, frozenset()).observations
    assert observation.identity == GitleaksIdentity("r", "f", "a", frozenset({"a", "b"}), 1, False, 3)
    assert (observation.severity, observation.attributes.line) == (Severity.CRITICAL, 7)


def test_the_line_of_a_leak_is_the_one_of_its_first_commit() -> None:
    report: GitleaksReport = {
        "schema_version": 1,
        "tool": "gitleaks",
        "tool_version": "8",
        "result": "ok",
        "targets": {"commits": 2, "files": 1},
        "findings": [row("a", 8, "history"), row("b", 3, "history")],
        "exclusions": [],
    }

    [observation] = read_scan(report, frozenset()).observations

    assert isinstance(observation.identity, GitleaksIdentity)
    assert observation.identity.origin_line == 8
