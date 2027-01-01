"""Processing of one stored report: compare it with the history of its stream and write the changes (design 4).

Safe to repeat and to run twice at once. The history admits a write only if nobody else wrote the stream since it was
read; the loser reads again and calculates again. A scan that needs several writes leaves its stream marked with what it
takes to calculate the same changes again, and whoever comes next finishes it first. The order of the last processed
scan moves in the last write. The severity of a vulnerability comes from the answers of `application.severity`, which
never stops a write. A stream written with another version of the identities moves to the current one first
(`application.migrate`).
"""

import zlib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from types import MappingProxyType
from typing import Protocol

from findings_tracker.application.migrate import IdentityVersionError, Move, StoredFinding, plan_migration
from findings_tracker.application.severity import Round, Severities
from findings_tracker.domain import identity
from findings_tracker.domain.evidence import CheckovEvidence
from findings_tracker.domain.history import (
    Change,
    Finding,
    Outcome,
    Scan,
    ScanRecord,
    StreamState,
    late_record,
    plan_scan,
)
from findings_tracker.domain.identity import PipAuditIdentity
from findings_tracker.domain.registry import Registry
from findings_tracker.domain.report import (
    MAX_OPEN_BYTES,
    METADATA_COMMIT,
    METADATA_RECEIVED_AT,
    FailureReason,
    Report,
    ReportError,
    ScanOrder,
    Severity,
    Tool,
    parse_report,
    parse_report_key,
    report_key,
)

# Each failed attempt means that somebody else wrote the stream in the meantime.
MAX_ATTEMPTS = 10
# What the state of a stream keeps of the rules that ran: its item is read by every list and must stay small.
MAX_STATE_RULES = 500
MAX_RULE_LENGTH = 64
_GZIP_FORMAT = 16 + zlib.MAX_WBITS


class ConflictError(Exception):
    """Another execution wrote the stream since it was read."""


class ItemTooLargeError(Exception):
    """A finding of this scan does not fit in the history. Nothing of the write was stored."""


class ContendedError(Exception):
    """The stream changed at every attempt; the event has to be delivered again."""


class UnknownKeyError(Exception):
    """The object is not a report."""


@dataclass(frozen=True)
class Stream:
    """The scans of one tool on one repository."""

    repository_key: str
    tool: Tool


@dataclass(frozen=True)
class Pending:
    """A scan that is being written. With the stored report, it gives the same changes again."""

    order: ScanOrder
    at: datetime
    commit: str
    allow_empty: bool


@dataclass(frozen=True)
class StreamRecord:
    """What the history keeps about a stream. `version` grows with each write that moves it."""

    version: int = 0
    state: StreamState = field(default_factory=StreamState)
    pending: Pending | None = None
    last_scan: ScanRecord | None = None
    open_by_severity: Mapping[Severity | None, int] = field(default_factory=dict)
    identity_version: int = field(default_factory=lambda: identity.IDENTITY_VERSION)
    # Of the last processed Checkov scan: the rules that an exception can name.
    rules_run: tuple[str, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    record: StreamRecord
    findings: tuple[StoredFinding, ...]


@dataclass(frozen=True)
class Update:
    """What one scan changes and has not been stored yet."""

    pending: Pending
    changes: Sequence[Change]
    scan: ScanRecord
    state: StreamState
    open_by_severity: Mapping[Severity | None, int]
    rules_run: tuple[str, ...] = ()


class History(Protocol):
    def read(self, stream: Stream) -> Snapshot:
        """The stream and all its findings, with consistent reads."""

    def records(self) -> Mapping[Stream, StreamRecord]:
        """Every stream, without its findings, with consistent reads."""

    def write(self, stream: Stream, read: StreamRecord, update: Update) -> None:
        """Store the update and move the order mark in the last step. Raises `ConflictError` or `ItemTooLargeError`."""

    def record_late(self, stream: Stream, scan: ScanRecord) -> bool:
        """Keep a scan that changes nothing. `False` when that scan is already recorded."""

    def scans(self, stream: Stream) -> Sequence[ScanRecord]:
        """Every scan received, in order."""

    def migrate(self, stream: Stream, read: StreamRecord, moves: Sequence[Move], pending: Pending) -> None:
        """Write each finding under its new key and mark the old one as replaced. The stream stays marked with
        `pending`, and takes the current identity version in the last step. Raises `ConflictError`."""


@dataclass(frozen=True)
class StoredReport:
    body: bytes
    metadata: Mapping[str, str]


class Reports(Protocol):
    def read(self, key: str) -> StoredReport: ...


class ReadScan(Protocol):
    def __call__(self, report: Report, allow_empty: frozenset[Tool]) -> Scan: ...


@dataclass(frozen=True)
class Result:
    stream: Stream
    order: ScanOrder
    outcome: Outcome
    reason: FailureReason | None = None
    changes: int = 0
    # Severities that could not be asked or read, which stay pending, and the types of those errors.
    unanswered: int = 0
    errors: tuple[str, ...] = ()


def as_before(
    findings: Sequence[StoredFinding], pending: ScanOrder | None
) -> tuple[list[Finding], dict[object, Finding]]:
    """The findings as they were before the pending scan, and what that scan already wrote, by key."""
    before: list[Finding] = []
    applied: dict[object, Finding] = {}
    for item in findings:
        if item.written_by != pending:
            before.append(item.finding)
            continue
        applied[item.finding.key] = item.finding
        if item.before:
            before.append(item.before)
    return before, applied


def _severities_of(round_: Round, scan: Scan, findings: Sequence[Finding]) -> Mapping[str, Severity]:
    """What the public database has said about the vulnerabilities of this scan; a failed scan changes nothing."""
    if scan.tool is not Tool.PIP_AUDIT or scan.failure:
        return {}
    observed = [o.identity.identifiers for o in scan.observations if isinstance(o.identity, PipAuditIdentity)]
    stored = [(f.identity.identifiers, f.is_open) for f in findings if isinstance(f.identity, PipAuditIdentity)]
    return round_.of_scan(observed, stored)


def _rules_run(scan: Scan, otherwise: tuple[str, ...]) -> tuple[str, ...]:
    """A scan that says nothing about rules leaves those of the one before it."""
    if not isinstance(scan.evidence, CheckovEvidence):
        return otherwise
    return tuple(sorted(rule for rule in scan.evidence.rules_run if len(rule) <= MAX_RULE_LENGTH))[:MAX_STATE_RULES]


def _open(compressed: bytes) -> bytes:
    """The stored gzip, never expanded beyond the limit of an open report."""
    stream = zlib.decompressobj(_GZIP_FORMAT)
    try:
        opened = stream.decompress(compressed, MAX_OPEN_BYTES + 1)
    except zlib.error:
        raise ReportError(FailureReason.BAD_GZIP) from None
    if len(opened) > MAX_OPEN_BYTES:
        raise ReportError(FailureReason.TOO_LARGE)
    if not stream.eof:
        raise ReportError(FailureReason.BAD_GZIP)
    return opened


class Process:
    def __init__(
        self,
        registry: Registry,
        reports: Reports,
        history: History,
        read_scan: ReadScan,
        new_id: Callable[[], str],
        severities: Severities,
        older_identities: Mapping[int, ReadScan] = MappingProxyType({}),
    ) -> None:
        """`older_identities` reads a report with each earlier version of the identities that some stream may still
        have."""
        self._older = older_identities
        self._severities = severities
        self._registry = registry
        self._reports = reports
        self._history = history
        self._read_scan = read_scan
        self._new_id = new_id

    def __call__(self, key: str) -> Result:
        parsed = parse_report_key(key)
        if parsed is None:
            raise UnknownKeyError
        repository_key, tool, order = parsed
        round_ = self._severities.start()
        result = self._handle(Stream(repository_key, tool), order, round_)
        # Any report asks for the vulnerabilities still pending, once its own history is stored (design 5).
        round_.ask_pending()
        return replace(result, unanswered=round_.unanswered, errors=tuple(sorted(round_.errors)))

    def _handle(self, stream: Stream, order: ScanOrder, round_: Round) -> Result:
        for _ in range(MAX_ATTEMPTS):
            snapshot = self._history.read(stream)
            pending = snapshot.record.pending
            try:
                if pending:
                    # An interrupted scan goes first, also when this report is another one.
                    if self._moved_identities(stream, snapshot, pending):
                        continue
                    stored = self._report(stream, pending.order)
                    finished = self._apply(stream, snapshot, pending, stored, round_)
                    if pending.order == order:
                        return finished
                    continue
                last = snapshot.record.state.last_order
                if last == order:
                    return Result(stream, order, Outcome.REPEATED)
                stored = self._report(stream, order)
                at = datetime.fromisoformat(stored.metadata[METADATA_RECEIVED_AT])
                commit = stored.metadata[METADATA_COMMIT]
                if last and order < last:
                    return self._late(stream, order, at, commit, stored)
                pending = Pending(order, at, commit, self._allows_empty(stream))
                if self._moved_identities(stream, snapshot, pending):
                    continue
                return self._apply(stream, snapshot, pending, stored, round_)
            except ConflictError:
                continue
        raise ContendedError

    def _moved_identities(self, stream: Stream, snapshot: Snapshot, pending: Pending) -> bool:
        """Before the first write of a stream of an earlier version (design 4.7). `True` when it was moved: the stream
        has to be read again, and is marked as writing the scan `pending`."""
        record = snapshot.record
        if record.identity_version == identity.IDENTITY_VERSION:
            return False
        read_old = self._older.get(record.identity_version)
        if read_old is None:
            raise IdentityVersionError

        def reading(read_scan: ReadScan) -> Callable[[ScanOrder], Scan]:
            return lambda order: self._scan(stream, self._report(stream, order), self._allows_empty(stream), read_scan)

        moves = plan_migration(
            snapshot.findings,
            scans=self._history.scans(stream),
            pending=pending.order,
            at=pending.at,
            last_success_at=record.state.last_success_at,
            read_old=reading(read_old),
            read_new=reading(self._read_scan),
            version=identity.IDENTITY_VERSION,
        )
        self._history.migrate(stream, record, moves, pending)
        return True

    def _report(self, stream: Stream, order: ScanOrder) -> StoredReport:
        return self._reports.read(report_key(stream.repository_key, stream.tool, order))

    def _allows_empty(self, stream: Stream) -> bool:
        """A repository that left the list is processed without the allowance: an empty scan then changes nothing."""
        return any(
            repository.stream_key == stream.repository_key and stream.tool in repository.allow_empty
            for repository in self._registry.repositories
        )

    def _scan(self, stream: Stream, stored: StoredReport, allow_empty: bool, read_scan: ReadScan | None = None) -> Scan:
        """A report that cannot be read is a failed scan (criterion 1.4)."""
        try:
            report = parse_report(_open(stored.body), stream.tool)
            return (read_scan or self._read_scan)(report, frozenset({stream.tool}) if allow_empty else frozenset())
        except ReportError as error:
            return Scan(stream.tool, None, error.reason)

    def _late(self, stream: Stream, order: ScanOrder, at: datetime, commit: str, stored: StoredReport) -> Result:
        scan = self._scan(stream, stored, self._allows_empty(stream))
        recorded = self._history.record_late(stream, late_record(scan, order, at, commit))
        return Result(stream, order, Outcome.LATE if recorded else Outcome.REPEATED, scan.failure)

    def _apply(
        self, stream: Stream, snapshot: Snapshot, pending: Pending, stored: StoredReport, round_: Round
    ) -> Result:
        """Calculate the changes from the findings as they were before this scan, and write those still missing."""
        base, applied = as_before(snapshot.findings, pending.order)
        # A solved finding that kept the key of an earlier version comes back as new (design 4.7).
        base = [f for f in base if f.is_open or f.key.version == identity.IDENTITY_VERSION]
        scan = self._scan(stream, stored, pending.allow_empty)
        plan = plan_scan(
            scan,
            stream=snapshot.record.state,
            findings=base,
            order=pending.order,
            commit=pending.commit,
            at=pending.at,
            new_id=self._new_id,
            vulnerability_severities=_severities_of(round_, scan, base),
        )
        assert plan.scan and plan.stream  # noqa: S101 - the order is newer than the last one
        after = {finding.key: finding for finding in base}
        after |= {change.finding.key: change.finding for change in plan.changes}
        totals = Counter(f.severity for f in (after | {f.key: f for f in applied.values()}).values() if f.is_open)
        changes = [change for change in plan.changes if change.finding.key not in applied]
        rules = snapshot.record.rules_run
        if plan.outcome is Outcome.PROCESSED:
            rules = _rules_run(scan, rules)
        update = Update(pending, changes, plan.scan, plan.stream, totals, rules)
        try:
            self._history.write(stream, snapshot.record, update)
        except ItemTooLargeError:
            update = self._too_large(snapshot, update)
            self._history.write(stream, snapshot.record, update)
        return Result(stream, pending.order, update.scan.outcome, update.scan.reason, len(update.changes))

    def _too_large(self, snapshot: Snapshot, update: Update) -> Update:
        """Nothing was stored: the scan fails as a whole, so that its stream does not stay blocked."""
        pending = update.pending
        scan = ScanRecord(
            pending.order,
            pending.at,
            pending.commit,
            update.scan.tool_version,
            Outcome.FAILED,
            FailureReason.TOO_LARGE,
        )
        # The last successful scan and its images stay.
        state = replace(snapshot.record.state, last_order=pending.order)
        totals = Counter(item.finding.severity for item in snapshot.findings if item.finding.is_open)
        return Update(pending, (), scan, state, totals, snapshot.record.rules_run)
