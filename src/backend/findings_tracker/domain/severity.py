"""The severity of a finding (criterion 4.4). `None` is "No severity"."""

from collections.abc import Iterable, Mapping

from findings_tracker.domain.report import RuleSeverity, Severity

GITLEAKS_SEVERITY = Severity.CRITICAL
# Most severe first: the order of the members of `Severity`.
_RANK: Mapping[Severity, int] = {severity: rank for rank, severity in enumerate(Severity, start=1)}
NO_SEVERITY_RANK = len(_RANK) + 1


def rank(severity: Severity | None) -> int:
    """1 for critical to 5 for "No severity", which goes last (A14)."""
    return NO_SEVERITY_RANK if severity is None else _RANK[severity]


def highest(severities: Iterable[Severity | None]) -> Severity | None:
    return min((severity for severity in severities if severity is not None), key=rank, default=None)


def of_rules(rows: Iterable[RuleSeverity]) -> dict[str, Severity]:
    """The severity of each Checkov rule of a report, the highest one when a rule comes more than once."""
    found: dict[str, Severity] = {}
    for row in rows:
        severity = Severity(row["severity"])
        current = found.get(row["check_id"], severity)
        found[row["check_id"]] = min(current, severity, key=rank)
    return found


def of_vulnerability(identifiers: Iterable[str], answers: Mapping[str, Severity]) -> Severity | None:
    """The severity of a vulnerability known by several identifiers, from the answers of the public database."""
    return highest(answers.get(identifier) for identifier in identifiers)
