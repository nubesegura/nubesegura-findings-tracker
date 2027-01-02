import pytest

from findings_tracker.domain.report import Severity
from findings_tracker.domain.severity import highest, of_rules, of_vulnerability, rank


def test_no_severity_goes_last() -> None:
    assert [rank(severity) for severity in (*Severity, None)] == [1, 2, 3, 4, 45, 5]


@pytest.mark.parametrize("order", [("low", "critical"), ("critical", "low")])
def test_a_rule_with_several_severities_takes_the_highest(order: tuple[str, str]) -> None:
    rows = [{"check_id": "SC-1", "severity": severity} for severity in order]
    assert of_rules(rows) == {"SC-1": Severity.CRITICAL}  # type: ignore[arg-type]


def test_a_vulnerability_without_an_answer_has_no_severity() -> None:
    answers = {"a": Severity.LOW, "b": Severity.HIGH}
    assert of_vulnerability(["a", "b", "c"], answers) is Severity.HIGH
    assert of_vulnerability(["c"], answers) is None
    assert highest([]) is None
