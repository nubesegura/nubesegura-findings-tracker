"""The two documents that the Security Hub portal publishes: the list of its reports and the detail of one of them
(design of spec 006, section 4). Both are untrusted: the parsers refuse them with a closed reason and never with a text
of theirs. The reading of the files is apart; these take bytes."""

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Any, cast

from findings_tracker.domain.report import Choice, ListOf, Record, ShapeError, Text, load_json

SCHEMA_VERSION = 1
# The reader checks them before and while it reads a body; the parsers check them again.
MAX_LIST_BYTES = 2 * 1024 * 1024
MAX_DETAIL_BYTES = 20 * 1024 * 1024
# Objects, lists and separators, counted before the JSON is built: a small file of empty objects can take more memory
# than the function has. A row of a report has fewer than twenty.
MAX_DETAIL_VALUES = 700_000
LINK_PREFIX = "https://docs.aws.amazon.com/"
# How far in the future the date of a listed report can be: the clocks of two accounts, nothing more.
CLOCK_SKEW = timedelta(minutes=10)


class Reason(StrEnum):
    """Why a reading failed: the closed list that the portal shows."""

    # Missing or denied: given by the reader, the parsers never see such a file.
    UNREADABLE = "unreadable"
    NOT_VALID = "not_valid"
    TOO_LARGE = "too_large"
    UNKNOWN_VERSION = "unknown_version"
    NO_FINDINGS = "no_findings"


class SechubError(Exception):
    """A reading that cannot be used. It carries the reason only: logs and the failure queue get its message."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class SechubSeverity(StrEnum):
    """Most severe first."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class RowState(StrEnum):
    """Worst first."""

    FAILS = "fails"
    NOT_EVALUATED = "not_evaluated"
    COMPLIES = "complies"
    NO_RESOURCES = "no_resources"


@dataclass(frozen=True)
class ListedReport:
    day: date
    run_id: str
    # The moment that the run identifier says.
    at: datetime


@dataclass(frozen=True)
class Row:
    """One finding of the report, with its texts as they came."""

    account_id: str
    account_name: str
    region: str
    control_id: str
    title: str
    severity: SechubSeverity
    state: RowState
    suppressed: bool
    resource_type: str
    resource_id: str
    first_seen: datetime
    remediation_url: str | None
    repo_name: str | None


@dataclass(frozen=True)
class CoverageRow:
    account_id: str
    account_name: str
    region: str
    control_id: str
    state: RowState
    # The control left Security Hub: the row is only a memory of it.
    missing: bool


@dataclass(frozen=True)
class DetailReport:
    run_id: str
    at: datetime
    rows: tuple[Row, ...]
    coverage: tuple[CoverageRow, ...]


_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def clean(text: str) -> str:
    """Without control and hidden characters, which could disguise a text on a screen."""
    return "".join("\ufffd" if unicodedata.category(char) in _HIDDEN else char for char in text)


# A lone surrogate is not text: it cannot be hashed or stored.
_SURROGATE = r"[\ud800-\udfff]"


@dataclass(frozen=True)
class _Matching(Text):
    """A text with a required form."""

    pattern: str = ""

    def check(self, value: object, path: str) -> None:
        super().check(value, path)
        if not re.fullmatch(self.pattern, str(value)):
            raise ShapeError(path)


@dataclass(frozen=True)
class _Nullable(Text):
    """`null`, or what `inner` admits."""

    inner: Text | Choice = field(default_factory=Text)

    def check(self, value: object, path: str) -> None:
        if value is not None:
            self.inner.check(value, path)


def _text(max_length: int = 256) -> Text:
    return Text(max_length=max_length, forbidden=_SURROGATE)


_DATE_FORM = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_TIME_FORM = rf"{_DATE_FORM}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}(\.[0-9]+)?(Z|\+00:00)"
_RUN_ID = _Matching(max_length=25, pattern=r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
_DATE = _Matching(max_length=10, pattern=_DATE_FORM)
_TIME = _Matching(max_length=40, pattern=_TIME_FORM)
_ACCOUNT = _Matching(max_length=12, pattern=r"[0-9]{12}")
# Printable ASCII without `#`, the separator of the key of a finding, which DynamoDB limits in bytes.
_KEY_PART = _Matching(max_length=128, pattern=r"[ !\"\x24-\x7e]+")
_BOOLEAN = Choice((False, True))
_SEVERITY = Choice(tuple(each.value for each in SechubSeverity))
_STATES = tuple(each.value for each in RowState)

_ENTRY = Record({"date": _DATE, "run_id": _RUN_ID})
_FINDING = Record(
    {
        "finding_id": _text(),
        "account_id": _ACCOUNT,
        "account_name": _text(),
        "region": _KEY_PART,
        "control_id": _KEY_PART,
        "control_title": _text(1024),
        "severity": _SEVERITY,
        "state": Choice(_STATES),
        "suppressed": _BOOLEAN,
        "resource_type": _text(),
        "resource_id": _text(2048),
        "first_seen": _TIME,
        "last_seen": _TIME,
        "remediation_url": _Nullable(inner=_text()),
        "daily_notice": _BOOLEAN,
        "repo_name": _Nullable(inner=Text(max_length=256, forbidden=_SURROGATE, min_length=0)),
        # Admitted so that a report with it is not refused; ignored for now.
        "project_name": _Nullable(inner=Text(max_length=256, forbidden=_SURROGATE, min_length=0)),
    },
    optional=frozenset({"repo_name", "project_name"}),
)
_COVERAGE = Record(
    {
        "account_id": _ACCOUNT,
        "account_name": _text(),
        "region": _KEY_PART,
        "control_id": _KEY_PART,
        "title": _text(1024),
        "severity": _SEVERITY,
        "state": Choice(_STATES),
        "missing_since": _Nullable(inner=_DATE),
        "last_state": _Nullable(inner=Choice(_STATES)),
    }
)
_DETAIL = Record(
    {
        "schema_version": Choice((SCHEMA_VERSION,)),
        "run_id": _RUN_ID,
        "run_kind": Choice(("daily", "refresh")),
        "generated_at": _TIME,
        "recording_checked": _BOOLEAN,
        "compared": _BOOLEAN,
        "comparison_incomplete": _BOOLEAN,
        "findings": ListOf(_FINDING),
        "coverage": ListOf(_COVERAGE),
    }
)


def _document(data: bytes, max_bytes: int) -> Mapping[str, Any]:
    """The object of a file, once its size and its version are known: another version can have other fields."""
    if len(data) > max_bytes or sum(map(data.count, (b"{", b"[", b","))) > MAX_DETAIL_VALUES:
        raise SechubError(Reason.TOO_LARGE)
    try:
        loaded = load_json(data)
    except ValueError:
        raise SechubError(Reason.NOT_VALID) from None
    if not isinstance(loaded, dict) or type(loaded.get("schema_version")) is not int:
        raise SechubError(Reason.NOT_VALID)
    if loaded["schema_version"] != SCHEMA_VERSION:
        raise SechubError(Reason.UNKNOWN_VERSION)
    return loaded


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(UTC)


def _listed(entry: object, now: datetime) -> ListedReport:
    _ENTRY.check(entry, "reports[]")
    found = cast("Mapping[str, str]", entry)
    day = date.fromisoformat(found["date"])
    at = datetime.strptime(found["run_id"][:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    if at.date() != day or at > now + CLOCK_SKEW:
        raise ShapeError("reports[]")
    return ListedReport(day, found["run_id"], at)


def parse_list(data: bytes, *, now: datetime) -> tuple[ListedReport, ...]:
    """The published reports, oldest first. Only `schema_version` and `reports` are used; one bad entry refuses all."""
    entries = _document(data, MAX_LIST_BYTES).get("reports")
    if not isinstance(entries, list):
        raise SechubError(Reason.NOT_VALID)
    try:
        listed = [_listed(entry, now) for entry in entries]
    except ShapeError, ValueError:
        raise SechubError(Reason.NOT_VALID) from None
    return tuple(sorted(listed, key=lambda each: each.run_id))


def _row(found: Mapping[str, Any]) -> Row:
    url = found["remediation_url"]
    if url is not None and not url.startswith(LINK_PREFIX):
        raise ShapeError("findings[].remediation_url")
    return Row(
        account_id=found["account_id"],
        account_name=found["account_name"],
        region=found["region"],
        control_id=found["control_id"],
        title=found["control_title"],
        severity=SechubSeverity(found["severity"]),
        state=RowState(found["state"]),
        suppressed=found["suppressed"],
        resource_type=found["resource_type"],
        resource_id=found["resource_id"],
        first_seen=_time(found["first_seen"]),
        remediation_url=url,
        repo_name=found.get("repo_name") or None,
    )


def _covered(found: Mapping[str, Any]) -> CoverageRow:
    return CoverageRow(
        account_id=found["account_id"],
        account_name=found["account_name"],
        region=found["region"],
        control_id=found["control_id"],
        state=RowState(found["state"]),
        missing=found["missing_since"] is not None,
    )


def parse_detail(data: bytes, listed: ListedReport) -> DetailReport:
    """The detail of the report that the list names."""
    document = _document(data, MAX_DETAIL_BYTES)
    try:
        _DETAIL.check(document, "$")
        at = _time(document["generated_at"])
        if document["run_id"] != listed.run_id or at.date() != listed.day:
            raise ShapeError("run_id")
        rows = tuple(_row(found) for found in document["findings"])
    except ShapeError, ValueError, OverflowError:
        raise SechubError(Reason.NOT_VALID) from None
    if not rows:
        raise SechubError(Reason.NO_FINDINGS)
    return DetailReport(listed.run_id, at, rows, tuple(_covered(found) for found in document["coverage"]))
