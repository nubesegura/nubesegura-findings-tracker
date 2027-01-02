"""ECR images: a vulnerability of a package in an image. The rows of the registry arrive already joined."""

from datetime import datetime

from findings_tracker.domain.evidence import EcrEvidence, Evidence
from findings_tracker.domain.history import Image
from findings_tracker.domain.identity import Attributes, EcrIdentity, Observation
from findings_tracker.domain.report import EcrReport, Severity


def read(report: EcrReport) -> tuple[tuple[Observation, ...], Evidence]:
    observations = tuple(
        Observation(
            EcrIdentity(row["image"], row["package"] or "", row["id"]),
            None if row["severity"] is None else Severity(row["severity"]),
            # In one order, so that the same versions in another one change nothing.
            Attributes(versions=tuple(sorted(set(row["versions"])))),
        )
        for row in report["findings"]
    )
    return observations, EcrEvidence()


def images(report: EcrReport) -> tuple[Image, ...]:
    return tuple(
        Image(each["name"], each["commit"], each["digest"], datetime.fromisoformat(each["scanned_at"]))
        for each in report["images"]
    )
