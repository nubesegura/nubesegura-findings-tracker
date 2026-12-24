"""Checkov: every row is a finding, numbered among the rows with the same rule, file and resource."""

from collections import Counter

from findings_tracker.domain.evidence import CheckovEvidence, Evidence, Paths
from findings_tracker.domain.identity import Attributes, CheckovIdentity, Observation
from findings_tracker.domain.report import CheckovReport
from findings_tracker.domain.severity import of_rules


def read(report: CheckovReport) -> tuple[tuple[Observation, ...], Evidence]:
    severities = of_rules(report["severities"])
    equal: Counter[tuple[str, str, str]] = Counter()
    observations: list[Observation] = []
    for row in sorted(report["findings"], key=lambda row: row["line"]):
        where = (row["check_id"], row["file_path"], row["resource"])
        equal[where] += 1
        observations.append(
            Observation(
                CheckovIdentity(*where, number=equal[where]),
                severities.get(row["check_id"]),
                Attributes(line=row["line"], rule_name=row["check_name"], check_status=row["status"]),
            )
        )
    files = frozenset(path for folder in report["targets"] for path in folder["files"])
    not_scanned = frozenset(report["not_scanned"])
    # A scan without any result proves nothing about its files, also when the repository allows it.
    looked_at = files - not_scanned if sum(folder["results"] for folder in report["targets"]) else frozenset()
    evidence = CheckovEvidence(
        paths=Paths(looked_at, (files - looked_at) | not_scanned),
        rules_run=frozenset(report["rules_run"]),
        not_evaluated=frozenset(
            (row["check_id"], row["file_path"], row["resource"]) for row in report["not_evaluated"]
        ),
    )
    return tuple(observations), evidence
