"""The rebuild of the history from the stored reports into a new table (design 4.8). An operator runs it.

The source table is only read. Each stream starts from what happened before its oldest stored report, and then the
reports are processed in order with the same rules, keeping the identifier of each finding of the source. A scan that
the source recorded as late is not applied: only its record is copied. The new table says how far each stream is, so a
run can stop at any moment and the next one goes on. Nothing is deleted.
"""

from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from findings_tracker.application.migrate import StoredFinding
from findings_tracker.application.process import (
    History,
    Process,
    ReadScan,
    Reports,
    Result,
    Snapshot,
    Stream,
    StreamRecord,
    Update,
)
from findings_tracker.application.severity import Answer, Answers, Severities
from findings_tracker.domain.history import Event, EventType, Finding, Outcome, ScanRecord, Status, StreamState
from findings_tracker.domain.identity import Attributes, Observation, Stored, pair
from findings_tracker.domain.registry import Registry
from findings_tracker.domain.report import ScanOrder, Severity, parse_report_key, report_key

# The name of the table that a rebuild writes has to carry it; no table in use has it.
TARGET_MARK = "rebuild"


class TargetRefusedError(Exception):
    """The target is the source, or a table that is not for a rebuild. Nothing was read or written."""


class Archive(Reports, Protocol):
    def stored_keys(self) -> Iterable[str]: ...


class Source(History, Answers, Protocol):
    def events(self, finding_id: str) -> Sequence[Event]: ...


class Target(Source, Protocol):
    def seed(
        self,
        stream: Stream,
        findings: Sequence[StoredFinding],
        events: Sequence[tuple[Finding, Event]],
        scans: Sequence[ScanRecord],
        record: StreamRecord,
    ) -> None: ...


def check_tables(source: str, target: str) -> None:
    if source == target or TARGET_MARK not in target:
        raise TargetRefusedError


class CopiedAnswers:
    """The answers about severities of the new table, taken from the source when it lacks them."""

    def __init__(self, source: Answers, target: Answers) -> None:
        self._source = source
        self._target = target

    def answer(self, identifier: str) -> Answer | None:
        answer = self._target.answer(identifier)
        if answer is None and (answer := self._source.answer(identifier)):
            self._target.keep(identifier, answer)
        return answer

    def keep(self, identifier: str, answer: Answer) -> None:
        self._target.keep(identifier, answer)

    def open_without_severity(self) -> Iterator[frozenset[str]]:
        return self._target.open_without_severity()


def _identifier_in(findings: Sequence[Finding], new: Finding) -> str | None:
    """The identifier that the source gave to this finding: by its key, or else by its identity."""
    for finding in findings:
        if finding.key == new.key:
            return finding.finding_id
    matches = pair([Observation(new.identity, None, Attributes())], [Stored(f.identity, f.is_open) for f in findings])
    return next((findings[index].finding_id for match in matches for index in match.stored), None)


class _KeepingIdentifiers:
    """The new history, where each new finding takes the identifier that it has in the source."""

    def __init__(self, source: History, target: History) -> None:
        self._source = source
        self._target = target

    def read(self, stream: Stream) -> Snapshot:
        return self._target.read(stream)

    def write(self, stream: Stream, read: StreamRecord, update: Update) -> None:
        source = [item.finding for item in self._source.read(stream).findings]
        copies = {(each.finding_id, each.solved_at): each.solved_image for each in source}
        taken = {item.finding.finding_id for item in self._target.read(stream).findings}
        changes = []
        for change in update.changes:
            if change.previous is None and change.event:
                free = [finding for finding in source if finding.finding_id not in taken]
                found = _identifier_in(free, change.finding) or change.finding.finding_id
                taken.add(found)
                change = replace(
                    change,
                    finding=replace(change.finding, finding_id=found),
                    event=replace(change.event, finding_id=found),
                )
            closed = change.finding
            if closed.solved_at and not closed.solved_image:
                # Closed by the first scan after the cut: only the source knows the image that had it.
                image = copies.get((closed.finding_id, closed.solved_at))
                change = replace(change, finding=replace(closed, solved_image=image))
            changes.append(change)
        self._target.write(stream, read, replace(update, changes=changes))

    def __getattr__(self, name: str) -> object:
        return getattr(self._target, name)


def _last_seen_at_the_cut(
    finding: Finding,
    events: Sequence[Event],
    later: Sequence[Event],
    scans: Sequence[ScanRecord],
    cut: datetime | None,
) -> datetime | None:
    """The last date seen that a finding had stored before the oldest report: only when it was solved or not being
    evaluated. `later` are its events after the cut and `cut` is the date of the first scan there."""
    last = events[-1]
    if last.type not in (EventType.SOLVED, EventType.NOT_EVALUATED):
        return None
    if last.type is EventType.SOLVED and finding.status is Status.SOLVED and finding.solved_at == last.at:
        return finding.last_seen
    seen = [s.at for s in scans if s.outcome is Outcome.PROCESSED and s.order < last.order]
    since = seen[-1] if seen else None
    if last.type is EventType.SOLVED or finding.last_seen == since:
        return since
    # The source saw it again: before the cut when that date is before it, or when it was missed anew after the cut.
    seen_before = finding.last_seen is not None and cut is not None and finding.last_seen < cut
    missed_anew = any(event.type is EventType.NOT_EVALUATED for event in later)
    return None if seen_before or missed_anew else since


def _at_the_cut(finding: Finding, events: Sequence[Event], last_seen: datetime | None) -> Finding:
    """The finding as its events before the oldest report left it. Its attributes are those of today: the reports that
    are applied next replace them when they have it."""
    status = [event for event in events if event.type is not EventType.NOT_EVALUATED]
    opening = next(event for event in reversed(status) if event.type is not EventType.SOLVED)
    solved = status[-1] if status[-1].type is EventType.SOLVED else None
    now_status = {EventType.SOLVED: Status.SOLVED, EventType.REOPENED: Status.REOPENED}
    return replace(
        finding,
        status=now_status.get(status[-1].type, Status.OPEN),
        open_since=opening.at,
        solved_at=solved.at if solved else None,
        solved_commit=solved.commit if solved else None,
        last_seen=last_seen,
        # The copy of the source is of its last closing: of an earlier one, the image is not known.
        solved_image=finding.solved_image if solved and solved.at == finding.solved_at else None,
    )


@dataclass(frozen=True)
class Progress:
    applied: int
    left: int
    # Stored reports that the new table had before this run.
    already: int
    # Scans of the source that the new table does not have and whose report is no longer stored.
    expired: int


class Rebuild:
    def __init__(
        self,
        registry: Registry,
        reports: Archive,
        source: Source,
        target: Target,
        read_scan: ReadScan,
        new_id: Callable[[], str],
        severities: Severities,
    ) -> None:
        self._reports = reports
        self._source = source
        self._target = target
        history = _KeepingIdentifiers(source, target)
        self._process = Process(registry, reports, history, read_scan, new_id, severities)  # type: ignore[arg-type]

    def __call__(self, limit: int | None = None, done: Callable[[Result], None] = lambda _: None) -> Progress:
        """Process up to `limit` of the reports that the new table does not have yet."""
        stored = self._stored()
        reached = self._target.records()
        streams = sorted(set(stored) | set(self._source.records()), key=str)
        scans = {stream: self._source.scans(stream) for stream in streams}
        for stream in streams:
            # A late scan changed nothing: its report is not applied and does not mark the oldest one.
            late = [scan for scan in scans[stream] if scan.outcome is Outcome.LATE]
            stored[stream] = sorted(set(stored.get(stream, [])) - {scan.order for scan in late})
            if stream not in reached:
                self._seed(stream, scans[stream], min(stored[stream], default=None))
            for scan in late:
                self._target.record_late(stream, scan)
        reached = self._target.records()
        missing: list[tuple[Stream, ScanOrder]] = []
        already = 0
        for stream in streams:
            last = reached[stream].state.last_order if stream in reached else None
            for order in stored[stream]:
                if last is None or order > last:
                    missing.append((stream, order))
                else:
                    already += 1
        now = missing[:limit]
        for stream, order in now:
            done(self._process(report_key(stream.repository_key, stream.tool, order)))
        expired = sum(self._expired(stream, scans[stream], stored[stream]) for stream in streams)
        return Progress(len(now), len(missing) - len(now), already, expired)

    def _expired(self, stream: Stream, scans: Sequence[ScanRecord], stored: Sequence[ScanOrder]) -> int:
        kept = {scan.order for scan in self._target.scans(stream)} | set(stored)
        return sum(scan.order not in kept for scan in scans if scan.outcome is not Outcome.LATE)

    def _stored(self) -> dict[Stream, list[ScanOrder]]:
        found: dict[Stream, list[ScanOrder]] = {}
        for key in self._reports.stored_keys():
            if parsed := parse_report_key(key):
                found.setdefault(Stream(parsed[0], parsed[1]), []).append(parsed[2])
        return found

    def _seed(self, stream: Stream, received: Sequence[ScanRecord], oldest: ScanOrder | None) -> None:
        """Copy what happened before the `oldest` stored report, or everything when there is none."""
        snapshot = self._source.read(stream)
        applied = [scan for scan in received if scan.outcome is not Outcome.LATE]
        scans = [scan for scan in applied if oldest is None or scan.order < oldest]
        if not scans:
            return
        cut = next((scan.at for scan in applied if oldest is not None and scan.order >= oldest), None)
        findings: list[StoredFinding] = []
        events: list[tuple[Finding, Event]] = []
        for item in snapshot.findings:
            finding = item.finding
            history = self._source.events(finding.finding_id)
            before = [event for event in history if oldest is None or event.order < oldest]
            if not before:
                continue
            if oldest is not None:
                seen = _last_seen_at_the_cut(finding, before, history[len(before) :], scans, cut)
                finding = _at_the_cut(finding, before, seen)
                item = StoredFinding(finding, scans[-1].order)
            findings.append(item)
            events.extend((finding, event) for event in before)
        record = snapshot.record if oldest is None else self._record_at_the_cut(findings, scans, snapshot.record.state)
        record = replace(record, version=1, pending=None, identity_version=snapshot.record.identity_version)
        self._target.seed(stream, findings, events, scans, record)

    def _record_at_the_cut(
        self, findings: Sequence[StoredFinding], scans: Sequence[ScanRecord], source: StreamState
    ) -> StreamRecord:
        successes = [scan.at for scan in scans if scan.outcome is Outcome.PROCESSED]
        success = successes[-1] if successes else None
        # The images of the source are those of the cut only when no scan succeeded after it.
        images = source.images if source.last_success_at == success else ()
        totals: dict[Severity | None, int] = {}
        for finding in (each.finding for each in findings):
            if finding.is_open:
                totals[finding.severity] = totals.get(finding.severity, 0) + 1
        return StreamRecord(
            state=StreamState(scans[-1].order, success, images),
            last_scan=scans[-1],
            open_by_severity=totals,
        )
