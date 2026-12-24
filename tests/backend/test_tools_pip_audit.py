from findings_tracker.adapters.tools import read_scan
from findings_tracker.domain.identity import PipAuditIdentity
from findings_tracker.domain.report import PipAuditReport


def test_a_row_is_known_by_its_file_normalized_package_and_identifiers() -> None:
    report: PipAuditReport = {
        "schema_version": 1,
        "tool": "pip-audit",
        "tool_version": "2",
        "result": "ok",
        "targets": [{"path": "r.txt", "packages": 1}],
        "findings": [
            {"file": "r.txt", "name": "A_b", "version": "1", "id": "P-1", "aliases": ["G-1"], "fix_versions": ["2"]}
        ],
        "not_evaluated": [],
        "not_scanned": [],
    }
    [observation] = read_scan(report, frozenset()).observations
    assert observation.identity == PipAuditIdentity("r.txt", "a-b", frozenset({"P-1", "G-1"}))
    assert observation.severity is None
    assert (observation.attributes.versions, observation.attributes.fix_versions) == (("1",), ("2",))
