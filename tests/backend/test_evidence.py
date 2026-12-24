import pytest

from findings_tracker.domain.evidence import CheckovEvidence, GitleaksEvidence, Paths, PipAuditEvidence
from findings_tracker.domain.identity import CheckovIdentity, GitleaksIdentity, Identity, PipAuditIdentity


@pytest.mark.parametrize(("path", "evaluated"), [("read", True), ("skipped", False), ("deleted", True)])
def test_only_a_path_that_git_no_longer_has_counts_when_it_was_not_looked_at(path: str, evaluated: bool) -> None:
    assert Paths(frozenset({"read"}), frozenset({"skipped"})).evaluates(path) is evaluated


def test_evidence_of_one_tool_proves_nothing_about_another() -> None:
    paths = Paths(frozenset(), frozenset())
    package: Identity = PipAuditIdentity("f", "p", frozenset({"i"}))
    rule: Identity = CheckovIdentity("r", "f", "x", 1)
    leak: Identity = GitleaksIdentity("r", "f", "a", frozenset(), 1, False, 1)
    assert not CheckovEvidence(paths, frozenset({"r"}), frozenset()).evaluates(package)
    assert not PipAuditEvidence(paths, frozenset()).evaluates(leak)
    assert not GitleaksEvidence(frozenset()).evaluates(rule)
