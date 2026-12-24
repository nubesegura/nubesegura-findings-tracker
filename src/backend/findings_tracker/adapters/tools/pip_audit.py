"""pip-audit: a vulnerability of a package in a requirements file. Its severity is not in the report."""

from findings_tracker.domain.evidence import Evidence, Paths, PipAuditEvidence
from findings_tracker.domain.identity import Attributes, Observation, PipAuditIdentity, package_name
from findings_tracker.domain.report import PipAuditReport


def read(report: PipAuditReport) -> tuple[tuple[Observation, ...], Evidence]:
    observations = tuple(
        Observation(
            PipAuditIdentity(row["file"], package_name(row["name"]), frozenset((row["id"], *row["aliases"]))),
            None,
            Attributes(versions=(row["version"],), fix_versions=tuple(row["fix_versions"])),
        )
        for row in report["findings"]
    )
    not_scanned = frozenset(report["not_scanned"])
    files = frozenset(target["path"] for target in report["targets"])
    looked_at = frozenset(target["path"] for target in report["targets"] if target["packages"]) - not_scanned
    evidence = PipAuditEvidence(
        paths=Paths(looked_at, (files - looked_at) | not_scanned),
        not_evaluated=frozenset((row["file"], package_name(row["name"])) for row in report["not_evaluated"]),
    )
    return observations, evidence
