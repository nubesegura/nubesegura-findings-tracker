"""Reception of one report: check who sends, then what it says, and store it once.

A refused sender raises `ClaimError` before the body is read, and stores nothing. An accepted sender with bad content
gets a failed mark stored in place of the report, so that the scan shows as failed.
"""

import gzip
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from findings_tracker.domain.claims import Sender, authorize
from findings_tracker.domain.registry import Registry
from findings_tracker.domain.report import (
    MAX_COMPRESSED_BYTES,
    MAX_OPEN_BYTES,
    METADATA_COMMIT,
    METADATA_RECEIVED_AT,
    METADATA_RUN_ID,
    FailureReason,
    ReportError,
    Tool,
    check_scan_times,
    failed_mark,
    parse_report,
    report_key,
    text_fields,
)
from findings_tracker.domain.secret_shapes import looks_secret

_GZIP_FORMAT = 16 + zlib.MAX_WBITS


class StoreUnavailableError(Exception):
    """The report could not be stored; the sender may try again."""

    code = "store_unavailable"

    def __init__(self) -> None:
        super().__init__(self.code)


class ReportStore(Protocol):
    def create(self, key: str, body: bytes, metadata: Mapping[str, str]) -> bool:
        """Write a new object. `False`, and nothing changes, when the key already exists."""


class Outcome(StrEnum):
    RECEIVED = "received"
    ALREADY_RECEIVED = "already_received"
    REFUSED = "refused"


@dataclass(frozen=True)
class Receipt:
    sender: Sender
    outcome: Outcome
    # Only for a refused content.
    reason: FailureReason | None = None
    path: str | None = None


def _open(compressed: bytes) -> bytes:
    """One gzip member, never expanded beyond the limit of an open report."""
    if len(compressed) > MAX_COMPRESSED_BYTES:
        raise ReportError(FailureReason.TOO_LARGE)
    stream = zlib.decompressobj(_GZIP_FORMAT)
    try:
        opened = stream.decompress(compressed, MAX_OPEN_BYTES + 1)
    except zlib.error:
        raise ReportError(FailureReason.BAD_GZIP) from None
    if len(opened) > MAX_OPEN_BYTES:
        raise ReportError(FailureReason.TOO_LARGE)
    if not stream.eof or stream.unused_data:
        raise ReportError(FailureReason.BAD_GZIP)
    return opened


def _checked(compressed: bytes, tool: Tool, now: datetime) -> bytes:
    """The open report, if it follows the contract, its results are recent and no text of it looks like a secret."""
    opened = _open(compressed)
    report = parse_report(opened, tool)
    check_scan_times(report, now)
    for path, kind, value in text_fields(report):
        if looks_secret(value, kind):
            raise ReportError(FailureReason.UNREDACTED_VALUE, path)
    return opened


class Receive:
    def __init__(self, registry: Registry, store: ReportStore, clock: Callable[[], datetime]) -> None:
        """`clock` gives the current time in UTC."""
        self._registry = registry
        self._store = store
        self._clock = clock

    def __call__(self, claims: Mapping[str, object], tool_name: object, read_body: Callable[[], bytes]) -> Receipt:
        """`read_body` gives the compressed body, or raises `ReportError`."""
        now = self._clock()
        sender = authorize(claims, tool_name, self._registry, now.date())
        try:
            opened = _checked(read_body(), sender.tool, now)
        except ReportError as error:
            self._create(sender, failed_mark(sender.tool, error.reason), now)
            return Receipt(sender, Outcome.REFUSED, error.reason, error.path)
        # Compressed again: the header of a gzip can carry texts that no check reads.
        created = self._create(sender, opened, now)
        return Receipt(sender, Outcome.RECEIVED if created else Outcome.ALREADY_RECEIVED)

    def _create(self, sender: Sender, content: bytes, now: datetime) -> bool:
        metadata = {
            METADATA_COMMIT: sender.commit,
            METADATA_RUN_ID: sender.run_id,
            METADATA_RECEIVED_AT: now.isoformat(),
        }
        key = report_key(sender.repository.stream_key, sender.tool, sender.order)
        return self._store.create(key, gzip.compress(content, mtime=0), metadata)
