from findings_tracker.adapters.tools import read_scan
from findings_tracker.domain.identity import CheckovIdentity
from findings_tracker.domain.report import CheckovReport, FailureReason, Severity


def test_rows_are_numbered_by_line_and_take_the_severity_of_their_rule() -> None:
    row = {"check_id": "SC-1", "check_name": "n", "file_path": "t/a", "resource": "R", "status": "EXCEPTED"}
    report: CheckovReport = {
        "schema_version": 1,
        "tool": "checkov",
        "tool_version": "9",
        "result": "ok",
        "targets": [{"path": "t", "files": ["t/a"], "results": 2}],
        "rules_run": ["SC-1"],
        "findings": [row | {"line": 8}, row | {"line": 2}, row | {"check_id": "OTHER", "line": 1}],  # type: ignore[list-item]
        "severities": [{"check_id": "SC-1", "severity": "medium"}],
        "not_evaluated": [],
        "not_scanned": [],
    }
    scan = read_scan(report, frozenset())
    assert [(o.identity, o.severity, o.attributes.line) for o in scan.observations] == [
        (CheckovIdentity("OTHER", "t/a", "R", 1), None, 1),
        (CheckovIdentity("SC-1", "t/a", "R", 1), Severity.MEDIUM, 2),
        (CheckovIdentity("SC-1", "t/a", "R", 2), Severity.MEDIUM, 8),
    ]
    assert (scan.tool_version, scan.failure) == ("9", None)


def test_a_failed_mark_keeps_its_reason() -> None:
    scan = read_scan({"schema_version": 1, "tool": "checkov", "result": "failed", "reason": "bad_json"}, frozenset())
    assert (scan.failure, scan.tool_version, scan.observations) == (FailureReason.BAD_JSON, None, ())
