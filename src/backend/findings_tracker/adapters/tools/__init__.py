"""One adapter for each tool: it turns a parsed report into the common format of the history rules."""

from findings_tracker.adapters.tools import checkov, ecr, gitleaks, pip_audit
from findings_tracker.domain.history import Scan
from findings_tracker.domain.report import FailureReason, Report, Tool, is_empty_scope


def read_scan(report: Report, allow_empty: frozenset[Tool]) -> Scan:
    """The scan of a report that `parse_report` accepted, or of a failed mark."""
    tool = Tool(report["tool"])
    if report["result"] == "failed":
        return Scan(tool, report.get("tool_version"), FailureReason(report["reason"]))
    if is_empty_scope(report, allow_empty):
        return Scan(tool, report["tool_version"], FailureReason.EMPTY_SCOPE)
    images = ecr.images(report) if report["tool"] == "ecr" else ()
    match report["tool"]:
        case "checkov":
            observations, evidence = checkov.read(report)
        case "pip-audit":
            observations, evidence = pip_audit.read(report)
        case "gitleaks":
            observations, evidence = gitleaks.read(report)
        case "ecr":
            observations, evidence = ecr.read(report)
    return Scan(tool, report["tool_version"], observations=observations, evidence=evidence, images=images)
