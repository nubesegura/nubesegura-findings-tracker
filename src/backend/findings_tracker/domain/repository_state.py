"""The state of a registered repository (criteria 3.1 to 3.4, assumptions A9, A10 and A17). Pure: the present time
comes as a parameter."""

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from findings_tracker.domain.history import Image, Outcome, ScanRecord
from findings_tracker.domain.report import Severity, Tool

# A scan older than this many whole days gets a warning (3.4).
WARNING_AGE_DAYS = 30
# The images are scanned every day: their warning counts hours, from the oldest scan of the registry.
IMAGE_WARNING_AGE = timedelta(hours=48)


class RepositoryState(StrEnum):
    """In the order of the list (A17)."""

    WITH_FINDINGS = "with_findings"
    SCAN_FAILED = "scan_failed"
    NOT_SCANNED = "not_scanned"
    # Every active finding is covered by an exception or a mark.
    NO_OPEN_FINDINGS = "no_open_findings"
    NO_FINDINGS = "no_findings"


class ToolState(StrEnum):
    FINISHED = "finished"
    FAILED = "failed"
    NOT_SCANNED = "not_scanned"


@dataclass(frozen=True)
class ToolHistory:
    """What the history keeps about the scans of one tool."""

    last_scan: ScanRecord | None = None
    last_success_at: datetime | None = None
    open_by_severity: Mapping[Severity | None, int] = field(default_factory=dict)
    # Of the last successful scan of the images.
    images: tuple[Image, ...] = ()


@dataclass(frozen=True)
class ToolStatus:
    tool: Tool
    state: ToolState
    # The last scan, and the last one that finished well.
    last_scan: ScanRecord | None
    last_success_at: datetime | None
    # Whole days (UTC) since the last scan, only when they are more than the limit.
    old_by_days: int | None
    # Only of the images: since when their result is from, when that is more than the limit.
    old_since: datetime | None = None


@dataclass(frozen=True)
class RepositoryStatus:
    state: RepositoryState
    open_by_severity: Mapping[Severity | None, int]
    tools: tuple[ToolStatus, ...]


def _tool_status(tool: Tool, history: ToolHistory, now: datetime) -> ToolStatus:
    scan = history.last_scan
    if scan is None:
        return ToolStatus(tool, ToolState.NOT_SCANNED, None, None, None)
    state = ToolState.FAILED if scan.outcome is Outcome.FAILED else ToolState.FINISHED
    if tool is Tool.ECR:
        # Without images, from the reception of the last successful scan.
        since = min((image.scanned_at for image in history.images), default=history.last_success_at)
        old_since = since if since and now - since > IMAGE_WARNING_AGE else None
        return ToolStatus(tool, state, scan, history.last_success_at, None, old_since)
    age = (now.date() - scan.at.date()).days
    return ToolStatus(tool, state, scan, history.last_success_at, age if age > WARNING_AGE_DAYS else None)


def repository_status(
    expected: frozenset[Tool], histories: Mapping[Tool, ToolHistory], now: datetime, *, covered: bool = False
) -> RepositoryStatus:
    """The first state that applies (A9). A tool that is no longer expected still counts its open findings."""
    shown = [tool for tool in Tool if tool in expected or tool in histories]
    tools = tuple(_tool_status(tool, histories.get(tool, ToolHistory()), now) for tool in shown)
    totals: Counter[Severity | None] = Counter()
    for history in histories.values():
        totals.update(history.open_by_severity)
    states = {status.state for status in tools if status.tool in expected}
    if sum(totals.values()):
        state = RepositoryState.WITH_FINDINGS
    elif ToolState.FAILED in states:
        state = RepositoryState.SCAN_FAILED
    elif ToolState.NOT_SCANNED in states:
        state = RepositoryState.NOT_SCANNED
    else:
        state = RepositoryState.NO_OPEN_FINDINGS if covered else RepositoryState.NO_FINDINGS
    return RepositoryStatus(state, totals, tools)


def list_order(status: RepositoryStatus) -> tuple[int, tuple[int, ...]]:
    """Sort key of the list (A17): by state and, with findings, the most severe first."""
    counts = tuple(-status.open_by_severity.get(severity, 0) for severity in (*Severity, None))
    return list(RepositoryState).index(status.state), counts
