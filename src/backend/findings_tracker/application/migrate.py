"""A change of identity (design 4.7): the findings of one stream move to the keys of the new version, keeping their
identifier, dates and events.

Both identities of a finding come from the report where it was last seen, read with the old version and with the new
one: the same row in each. A solved finding whose report is more than one year old, or cannot give it, keeps its old
key. An open one that cannot move stops its stream: a change of identity never closes or reopens a finding.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from findings_tracker.domain.history import Finding, Outcome, Scan, ScanRecord
from findings_tracker.domain.identity import (
    FindingKey,
    Identity,
    Numbers,
    Observation,
    PipAuditIdentity,
    Stored,
    accumulate,
    key_of,
    pair,
    with_free_key,
)
from findings_tracker.domain.report import ScanOrder

REPORT_LIFETIME = timedelta(days=365)


class IdentityVersionError(Exception):
    """The stream has identities that the code cannot read or move. Nothing is written."""


@dataclass(frozen=True)
class StoredFinding:
    finding: Finding
    # The last scan that wrote it, and what it was before that scan if it was pending; `None` for a new one.
    written_by: ScanOrder
    before: Finding | None = None


@dataclass(frozen=True)
class Move:
    old: StoredFinding
    # The key that takes its place.
    into: FindingKey
    # `None` when another finding has that key: the two became one, and each keeps its events.
    new: StoredFinding | None


ReadReport = Callable[[ScanOrder], Scan]


def _references(
    findings: Sequence[StoredFinding],
    scans: Sequence[ScanRecord],
    pending: ScanOrder,
    at: datetime,
    last_success_at: datetime | None,
) -> dict[ScanOrder, list[StoredFinding]]:
    """The findings by the report that gives their identities: that of the scan where each was last seen."""
    processed = {scan.at: scan.order for scan in scans if scan.outcome is Outcome.PROCESSED}
    found: dict[ScanOrder, list[StoredFinding]] = {}
    for item in findings:
        seen_at = item.finding.last_seen or last_success_at
        if item.written_by == pending and not item.finding.last_seen:
            found.setdefault(pending, []).append(item)
        elif seen_at and at - seen_at < REPORT_LIFETIME and seen_at in processed:
            found.setdefault(processed[seen_at], []).append(item)
    return found


def _row(rows: Sequence[Observation], matched: Observation) -> int:
    """The position in the report of what was paired; pip-audit joins the rows of one vulnerability."""
    identity = matched.identity
    for position, row in enumerate(rows):
        if row is matched:
            return position
        other = row.identity
        if (
            isinstance(identity, PipAuditIdentity)
            and isinstance(other, PipAuditIdentity)
            and (identity.file, identity.package) == (other.file, other.package)
            and identity.identifiers & other.identifiers
        ):
            return position
    raise LookupError


def plan_migration(
    findings: Sequence[StoredFinding],
    *,
    scans: Sequence[ScanRecord],
    pending: ScanOrder,
    at: datetime,
    last_success_at: datetime | None,
    read_old: ReadReport,
    read_new: ReadReport,
    version: int,
) -> list[Move]:
    """What to do with the findings of another version. `pending` and `at` are the scan that asks for the change."""
    old_keys = [item for item in findings if item.finding.key.version != version]
    seen: list[tuple[StoredFinding, Identity]] = []
    for order, group in _references(old_keys, scans, pending, at, last_success_at).items():
        old, new = read_old(order), read_new(order)
        if len(old.observations) != len(new.observations):
            continue
        stored = [Stored(item.finding.identity, item.finding.is_open) for item in group]
        for match in pair(old.observations, stored):
            for index in match.stored:
                row = _row(old.observations, match.observation)
                seen.append((group[index], new.observations[row].identity))
    moves = _moves(seen, {item.finding.key for item in findings})
    moved = {move.old.finding.finding_id for move in moves}
    if any(item.finding.is_open and item.finding.finding_id not in moved for item in old_keys):
        raise IdentityVersionError
    return moves


def _moves(seen: Sequence[tuple[StoredFinding, Identity]], used: set[FindingKey]) -> list[Move]:
    """A new key for each finding with its new identity. When two become the same one, the open and oldest one stays."""
    moves: list[Move] = []
    lowest: Numbers = {}

    def rank(each: tuple[StoredFinding, Identity]) -> tuple[bool, datetime, str]:
        finding = each[0].finding
        return not finding.is_open, finding.opened_at, str(finding.key)

    for item, new_identity in sorted(seen, key=rank):
        identity = with_free_key(accumulate(new_identity, item.finding.identity), used.__contains__, lowest)
        key = key_of(identity)
        if key in used:
            # Only the public database joins vulnerabilities; any other collision is a wrong new identity.
            if not isinstance(identity, PipAuditIdentity):
                raise IdentityVersionError
            moves.append(Move(item, key, None))
            continue
        used.add(key)
        before = item.before and replace(item.before, key=key, identity=identity)
        finding = replace(item.finding, key=key, identity=identity)
        moves.append(Move(item, key, StoredFinding(finding, item.written_by, before)))
    return moves
