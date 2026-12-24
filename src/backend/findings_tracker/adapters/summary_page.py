"""The page of stage 1 as plain text, in `summary/latest.txt` of the reports bucket.

Texts that come from reports or settings are written in one line and without control or formatting characters, so that
they cannot fake another line. The page has a limit of size: the findings that do not fit are counted in it.
"""

import unicodedata
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from findings_tracker.application.summary import ListedFinding, RepositorySummary, Summary
from findings_tracker.domain.history import Status
from findings_tracker.domain.identity import CheckovIdentity, GitleaksIdentity, PipAuditIdentity
from findings_tracker.domain.report import Severity, Tool
from findings_tracker.domain.repository_state import RepositoryState, ToolState, ToolStatus
from findings_tracker.domain.severity import rank

PAGE_KEY = "summary/latest.txt"
MAX_PAGE_BYTES = 1_000_000
MAX_TEXT_LENGTH = 200
# Room for the line that says how many findings of a repository are left out.
_NOTE_BYTES = 100

REPOSITORY_LABELS: Mapping[RepositoryState, str] = {
    RepositoryState.WITH_FINDINGS: "With findings",
    RepositoryState.SCAN_FAILED: "Scan failed",
    RepositoryState.NOT_SCANNED: "Not scanned",
    RepositoryState.NO_FINDINGS: "No findings",
}
STATUS_LABELS: Mapping[Status, str] = {
    Status.OPEN: "Open",
    Status.REOPENED: "Reopened",
    Status.SOLVED: "No longer reported",
}
_TOOL_LABELS: Mapping[Tool, str] = {Tool.CHECKOV: "Checkov", Tool.PIP_AUDIT: "pip-audit", Tool.GITLEAKS: "gitleaks"}


def clean(text: str) -> str:
    """One line of visible characters, not too long."""
    visible = "".join(
        "?" if unicodedata.category(char)[0] == "C" or unicodedata.category(char) in ("Zl", "Zp") else char
        for char in text
    )
    return visible if len(visible) <= MAX_TEXT_LENGTH else f"{visible[: MAX_TEXT_LENGTH - 3]}..."


def _day(at: datetime) -> str:
    return f"{at.day} {at:%b %Y}"


def _severity(severity: Severity | None) -> str:
    return severity.value.capitalize() if severity else "No severity"


def _title(repository: RepositorySummary) -> str:
    name = clean(repository.name) if repository.name else f"Private repository {repository.repository_id}"
    return f"== {name} - {REPOSITORY_LABELS[repository.status.state]}"


def _tool_lines(status: ToolStatus, updating: bool) -> Iterable[str]:
    label, scan = _TOOL_LABELS[status.tool], status.last_scan
    note = " - update in progress" if updating else ""
    if scan is None:
        yield f"  {label}: Not scanned{note}"
        return
    if status.state is ToolState.FAILED:
        reason = scan.reason.value if scan.reason else "unknown"
        good = _day(status.last_success_at) if status.last_success_at else "never"
        yield f"  {label}: Scan failed on {_day(scan.at)} ({reason}); last good scan: {good}{note}"
    else:
        yield f"  {label}: Finished on {_day(scan.at)}{note}"
    if status.old_by_days is not None:
        yield f"    WARNING: the last scan of {label} is {status.old_by_days} days old ({_day(scan.at)})"


def _header(repository: RepositorySummary) -> list[str]:
    totals = repository.status.open_by_severity
    counts = ", ".join(f"{totals.get(severity, 0)} {_severity(severity)}" for severity in (*Severity, None))
    lines = ["", _title(repository), f"Open findings: {counts}", "Scans:"]
    for status in repository.status.tools:
        lines.extend(_tool_lines(status, status.tool in repository.updating))
    return lines


def _subject(listed: ListedFinding) -> str:
    """The rule and the place of a finding."""
    identity, attributes = listed.finding.identity, listed.finding.attributes
    line = f":{attributes.line}" if attributes.line is not None else ""
    match identity:
        case CheckovIdentity():
            parts = [identity.rule, f"{identity.file}{line}", identity.resource, attributes.rule_name or ""]
        case PipAuditIdentity():
            versions = ", ".join(attributes.versions)
            parts = [" ".join(sorted(identity.identifiers)), identity.file, f"{identity.package} {versions}"]
        case GitleaksIdentity():
            parts = [identity.rule, f"{identity.file}{line}"]
    return " | ".join(clean(part) for part in parts if part)


def _finding_lines(listed: ListedFinding) -> str:
    finding = listed.finding
    dates = [f"opened {_day(finding.opened_at)}"]
    if finding.open_since != finding.opened_at:
        dates.append(f"reopened {_day(finding.open_since)}")
    if finding.solved_at:
        dates.append(f"no longer reported {_day(finding.solved_at)}")
    dates.append(f"last seen {_day(listed.last_seen)}")
    head = f"  [{STATUS_LABELS[finding.status]}] {_severity(finding.severity)} | {_TOOL_LABELS[listed.tool]}"
    return f"{head} | {_subject(listed)}\n      {', '.join(dates)}"


def _priority(listed: ListedFinding) -> tuple[bool, int, float, str]:
    """Open ones first, the most severe and then the oldest; then the ones no longer reported, the newest first."""
    finding = listed.finding
    if finding.solved_at:
        return True, 0, -finding.solved_at.timestamp(), finding.finding_id
    return False, rank(finding.severity), finding.open_since.timestamp(), finding.finding_id


def render(summary: Summary) -> str:
    head = [
        "Findings tracker - summary",
        f"Generated: {_day(summary.at)} {summary.at:%H:%M} UTC",
        f"Registered repositories: {len(summary.repositories)}",
    ]
    headers = [_header(repository) for repository in summary.repositories]
    fixed = "\n".join(head + [line for header in headers for line in header])
    room = MAX_PAGE_BYTES - len(fixed.encode()) - _NOTE_BYTES * len(headers)
    # The open findings of every repository go in before any finding that is no longer reported.
    wanted = sorted(
        ((_priority(listed), index, _finding_lines(listed))
         for index, repository in enumerate(summary.repositories)
         for listed in repository.findings)
    )  # fmt: skip
    shown: list[list[str]] = [[] for _ in headers]
    left_out = [0] * len(headers)
    for _, index, text in wanted:
        size = len(text.encode()) + len("\nFindings:\n")
        if size <= room:
            room -= size
            shown[index].append(text)
        else:
            left_out[index] += 1
    for header, findings, hidden in zip(headers, shown, left_out, strict=True):
        head.extend(header)
        if findings:
            head.extend(["Findings:", *findings])
        if hidden:
            head.append(f"  NOT SHOWN: {hidden} more findings, the page reached its size limit.")
    return "\n".join(head) + "\n"


class S3SummaryPage:
    def __init__(self, client: Any, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    def write(self, summary: Summary) -> None:
        body = render(summary).encode()
        self._client.put_object(Bucket=self._bucket, Key=PAGE_KEY, Body=body, ContentType="text/plain; charset=utf-8")
