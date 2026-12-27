"""The original report of one scan (design 7.2, criteria 4.5 and 6.4, assumption A16): what is left of it and why."""

from collections.abc import Callable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from findings_tracker.application.process import Reports, Stream
from findings_tracker.domain.history import ScanRecord
from findings_tracker.domain.registry import Registry
from findings_tracker.domain.report import FailureReason, ScanOrder, Tool, report_key

# The bucket deletes a report after this long (design 11); from then on it is not offered, even if it is still there.
REPORT_LIFETIME = timedelta(days=365)
# The processing can also fail a scan for these after the reception stored its report.
_ALSO_AFTER_RECEPTION = frozenset({FailureReason.EMPTY_SCOPE, FailureReason.TOO_LARGE})


class InvalidParameterError(Exception):
    """A parameter is not in its closed list or does not have its format. It carries nothing of the request."""


class NotFoundError(Exception):
    """What was asked for does not exist, or belongs to a repository that is not registered."""


class ReportNotKeptError(Exception):
    """The scan failed: what was stored, if anything, is not its original report."""


class ReportDeletedError(Exception):
    """The report was deleted by its age."""


class Availability(StrEnum):
    AVAILABLE = "available"
    NOT_KEPT = "not_kept"
    DELETED = "deleted"


def availability(scan: ScanRecord, now: datetime) -> Availability:
    """Known from the scan alone, so that the list of scans does not read the bucket."""
    # A failed mark has no version of the tool; a report that was read has one.
    original = scan.reason is None or (scan.reason in _ALSO_AFTER_RECEPTION and scan.tool_version is not None)
    if not original:
        return Availability.NOT_KEPT
    return Availability.DELETED if now - scan.at >= REPORT_LIFETIME else Availability.AVAILABLE


class ScanRecords(Protocol):
    def scan(self, stream: Stream, order: ScanOrder) -> ScanRecord | None:
        """Raise StoreUnavailableError when it cannot be read."""


class ReadReport:
    def __init__(self, registry: Registry, scans: ScanRecords, reports: Reports, clock: Callable[[], datetime]) -> None:
        """`clock` gives the current time in UTC."""
        self._registry = registry
        self._scans = scans
        self._reports = reports
        self._clock = clock

    def __call__(self, repository_id: int, tool: Tool, order: ScanOrder) -> bytes:
        """The stored gzip, as it is."""
        keys = [each.stream_key for each in self._registry.repositories if each.repository_id == repository_id]
        if not keys:
            raise NotFoundError
        stream = Stream(keys[0], tool)
        scan = self._scans.scan(stream, order)
        if scan is None:
            raise NotFoundError
        match availability(scan, self._clock()):
            case Availability.NOT_KEPT:
                raise ReportNotKeptError
            case Availability.DELETED:
                raise ReportDeletedError
        return self._reports.read(report_key(stream.repository_key, tool, order)).body
