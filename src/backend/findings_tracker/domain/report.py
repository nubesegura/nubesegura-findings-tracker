"""The report that a sending step sends: the contract of reception, processing and storage.

The shapes below are the only definition of the contract. The code validates with them, and `schemas/report.schema.json`
is their published form (`report_schema`); a test fails when both differ. A report never says who sent it, which commit
it is or when: the reception takes that from the verified token and keeps it next to the stored object.
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Literal, NotRequired, TypedDict, cast

SCHEMA_VERSION = 1
MAX_COMPRESSED_BYTES = 3 * 1024 * 1024
MAX_OPEN_BYTES = 20 * 1024 * 1024
# The audience of the token of GitHub Actions: the sending step asks for it and the reception requires it.
AUDIENCE = "nubesegura-findings-tracker"
# The request names its tool outside the body, so that a body that cannot be read still marks one scan as failed.
TOOL_PARAMETER = "tool"
# Metadata of the stored object. The repository, the tool and the order are in its key.
METADATA_COMMIT = "commit"
METADATA_RUN_ID = "run-id"
METADATA_RECEIVED_AT = "received-at"


class Tool(StrEnum):
    CHECKOV = "checkov"
    PIP_AUDIT = "pip-audit"
    GITLEAKS = "gitleaks"
    ECR = "ecr"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FailureReason(StrEnum):
    """Why a scan failed: the closed list of the report, of the failed mark and of a refusal."""

    # Found by the sending step.
    TOOL_ERROR = "tool_error"
    TIMEOUT = "timeout"
    SETUP_FAILED = "setup_failed"
    FILE_NOT_AUDITED = "file_not_audited"
    VALUE_UNREADABLE = "value_unreadable"
    # Found by the reading step of the images.
    NO_IMAGE = "no_image"
    SCAN_FAILED = "scan_failed"
    IMAGE_NOT_SUPPORTED = "image_not_supported"
    INCOMPLETE_RESULT = "incomplete_result"
    REGISTRY_UNREADABLE = "registry_unreadable"
    # Found by the reading step or by the portal.
    OLD_RESULT = "old_result"
    # Found by the sending step or by the portal.
    EMPTY_SCOPE = "empty_scope"
    TOO_LARGE = "too_large"
    # Found by the portal.
    BAD_GZIP = "bad_gzip"
    BAD_JSON = "bad_json"
    BAD_SCHEMA = "bad_schema"
    UNSUPPORTED_TOOL = "unsupported_tool"
    UNREDACTED_VALUE = "unredacted_value"


class ReportError(Exception):
    """A refused report: a closed code and a field path of `FIELD_PATHS`, never a value or an unknown name."""

    def __init__(self, reason: FailureReason, path: str = "$") -> None:
        super().__init__(f"{reason} at {path}")
        self.reason = reason
        self.path = path


class ShapeError(Exception):
    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path


class Kind(StrEnum):
    """What a text is, for the check of secret values: the randomness limit applies only to `TEXT`."""

    COMMIT = "commit"
    PATH = "path"
    IDENTIFIER = "identifier"
    TEXT = "text"


_CONTROL = r"[\x00-\x1f\x7f\ud800-\udfff]"
_OUTSIDE_THE_REPOSITORY = rf"{_CONTROL}|^/|(^|/)\.\.(/|$)"


def _child(path: str, name: str) -> str:
    return name if path == "$" else f"{path}.{name}"


@dataclass(frozen=True)
class Text:
    kind: Kind = Kind.IDENTIFIER
    max_length: int = 1024
    forbidden: str = _CONTROL
    min_length: int = 1

    def check(self, value: object, path: str) -> None:
        if not (isinstance(value, str) and self.min_length <= len(value) <= self.max_length):
            raise ShapeError(path)
        if re.search(self.forbidden, value):
            raise ShapeError(path)

    def schema(self) -> dict[str, Any]:
        return {
            "type": "string",
            "minLength": self.min_length,
            "maxLength": self.max_length,
            "not": {"pattern": self.forbidden},
        }

    def paths(self, path: str) -> Iterator[str]:
        yield path

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        yield path, self.kind, value


@dataclass(frozen=True)
class Number:
    minimum: int = 0
    maximum: int = 10_000_000

    def check(self, value: object, path: str) -> None:
        if type(value) is not int or not self.minimum <= value <= self.maximum:
            raise ShapeError(path)

    def schema(self) -> dict[str, Any]:
        return {"type": "integer", "minimum": self.minimum, "maximum": self.maximum}

    def paths(self, path: str) -> Iterator[str]:
        yield path

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        yield from ()


@dataclass(frozen=True)
class Choice:
    values: tuple[str | int, ...]

    def check(self, value: object, path: str) -> None:
        if not any(type(value) is type(allowed) and value == allowed for allowed in self.values):
            raise ShapeError(path)

    def schema(self) -> dict[str, Any]:
        return {"const": self.values[0]} if len(self.values) == 1 else {"enum": list(self.values)}

    def paths(self, path: str) -> Iterator[str]:
        yield path

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        yield from ()


@dataclass(frozen=True)
class ListOf:
    item: Shape
    # Every list of a report has one; a list of a file of this repository needs none.
    maximum: int | None = None

    def check(self, value: object, path: str) -> None:
        if not isinstance(value, list):
            raise ShapeError(path)
        # Before any element is read: the cap bounds the work that a report can ask for.
        if self.maximum is not None and len(value) > self.maximum:
            raise ReportError(FailureReason.TOO_LARGE, path)
        for element in value:
            self.item.check(element, f"{path}[]")

    def schema(self) -> dict[str, Any]:
        limit = {} if self.maximum is None else {"maxItems": self.maximum}
        return {"type": "array", **limit, "items": self.item.schema()}

    def paths(self, path: str) -> Iterator[str]:
        yield path
        yield from self.item.paths(f"{path}[]")

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        for element in value:
            yield from self.item.texts(element, f"{path}[]")


@dataclass(frozen=True)
class Record:
    """An object with these fields and no other."""

    fields: Mapping[str, Shape]
    optional: frozenset[str] = field(default_factory=frozenset)

    def check(self, value: object, path: str) -> None:
        if not isinstance(value, dict) or not value.keys() <= self.fields.keys():
            raise ShapeError(path)
        for name, shape in self.fields.items():
            if name in value:
                shape.check(value[name], _child(path, name))
            elif name not in self.optional:
                raise ShapeError(_child(path, name))

    def schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": [name for name in self.fields if name not in self.optional],
            "properties": {name: shape.schema() for name, shape in self.fields.items()},
        }

    def paths(self, path: str) -> Iterator[str]:
        yield path
        for name, shape in self.fields.items():
            yield from shape.paths(_child(path, name))

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        for name, shape in self.fields.items():
            if name in value:
                yield from shape.texts(value[name], _child(path, name))


@dataclass(frozen=True)
class Nullable:
    """A field that is there and can be null."""

    item: Text | Choice

    def check(self, value: object, path: str) -> None:
        if value is not None:
            self.item.check(value, path)

    def schema(self) -> dict[str, Any]:
        return {"anyOf": [self.item.schema(), {"type": "null"}]}

    def paths(self, path: str) -> Iterator[str]:
        yield path

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        if value is not None:
            yield from self.item.texts(value, path)


# A date and time in UTC, without anything after it.
_UTC_TIME = (
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(\.[0-9]{1,6})?(Z|\+00:00)(?![\s\S])"
)


@dataclass(frozen=True)
class UtcTime:
    def check(self, value: object, path: str) -> None:
        if not (isinstance(value, str) and re.search(_UTC_TIME, value)):
            raise ShapeError(path)
        try:
            datetime.fromisoformat(value)
        except ValueError:
            raise ShapeError(path) from None

    def schema(self) -> dict[str, Any]:
        return {"type": "string", "pattern": _UTC_TIME}

    def paths(self, path: str) -> Iterator[str]:
        yield path

    def texts(self, value: Any, path: str) -> Iterator[tuple[str, Kind, str]]:
        yield from ()


type Shape = Text | Number | Choice | ListOf | Record | Nullable | UtcTime

# The elements that each list of a report may have (the published schema shows them). The body has its own limit too.
MAX_FINDINGS = 10_000
# Tracked files of a repository.
MAX_FILES = 50_000
# Folders of Checkov and requirement files of pip-audit.
MAX_TARGETS = 1_000
MAX_RULES = 2_000
MAX_EXCLUSIONS = 10_000
# Aliases and fixed versions of one vulnerability.
MAX_PER_VULNERABILITY = 100
# Images of one repository, and installed versions of one package in an image.
MAX_IMAGES = 20
MAX_IMAGE_VERSIONS = 20
# The only version of the tool of the images: the registry gives none.
IMAGE_TOOL_VERSION = "basic-1"
# How old the result of a scan of an image may be when it arrives, and how far ahead of the clock of the portal.
MAX_IMAGE_SCAN_AGE = timedelta(hours=49)
MAX_IMAGE_SCAN_AHEAD = timedelta(minutes=10)

# A normalized distribution name (`identity.package_name`). Anything else can be a line of a requirements file.
NOT_A_PACKAGE_NAME = r"[^a-z0-9-]|^-|-$|--"

_PATH = Text(Kind.PATH, forbidden=_OUTSIDE_THE_REPOSITORY)
_COMMIT = Text(Kind.COMMIT, max_length=40, min_length=40, forbidden=r"[^0-9a-f]")
_ID = Text(max_length=256)
_NAME = Text()
_PACKAGE = Text(max_length=256, forbidden=NOT_A_PACKAGE_NAME)
_LINE = Number()
_SCC_RULE = Text(max_length=256, forbidden=rf"^(?!SC-)|{_CONTROL}")
# The name of the registry pattern, without the address; twelve digits in a row could be an account.
_IMAGE = Text(
    max_length=256,
    forbidden=rf"^(?!ecr-useast2-[a-z0-9]+(-[a-z0-9]+)+-org(?![\s\S]))|[0-9]{{12}}|{_CONTROL}",
)
_DIGEST = Text(max_length=71, min_length=71, forbidden=rf"^(?!sha256:[0-9a-f]{{64}})|{_CONTROL}")
# Visible ASCII without spaces: no control, hidden or right-to-left character.
_VISIBLE = Text(max_length=256, forbidden=r"[^!-~]")
# The severities that a Checkov report may give to a rule, one by one: the list of the portal has more.
_RULE_SEVERITIES = ("critical", "high", "medium", "low")


def _ok(tool: Tool, fields: Mapping[str, Shape]) -> Record:
    common: dict[str, Shape] = {
        "schema_version": Choice((SCHEMA_VERSION,)),
        "tool": Choice((tool.value,)),
        "tool_version": Text(max_length=64),
        "result": Choice(("ok",)),
    }
    return Record(common | dict(fields))


SHAPES: Mapping[str, Record] = {
    "CheckovReport": _ok(
        Tool.CHECKOV,
        {
            "targets": ListOf(
                Record({"path": _PATH, "files": ListOf(_PATH, MAX_FILES), "results": Number()}), MAX_TARGETS
            ),
            "rules_run": ListOf(_ID, MAX_RULES),
            "findings": ListOf(
                Record(
                    {
                        "check_id": _ID,
                        "check_name": Text(Kind.TEXT, max_length=512),
                        "file_path": _PATH,
                        "resource": _NAME,
                        "status": Choice(("FAILED", "REJECTED-SKIP", "EXCEPTED")),
                        "line": _LINE,
                    }
                ),
                MAX_FINDINGS,
            ),
            "severities": ListOf(Record({"check_id": _SCC_RULE, "severity": Choice(_RULE_SEVERITIES)}), MAX_RULES),
            "not_evaluated": ListOf(Record({"check_id": _ID, "file_path": _PATH, "resource": _NAME}), MAX_FINDINGS),
            "not_scanned": ListOf(_PATH, MAX_FILES),
        },
    ),
    "PipAuditReport": _ok(
        Tool.PIP_AUDIT,
        {
            "targets": ListOf(Record({"path": _PATH, "packages": Number()}), MAX_TARGETS),
            "findings": ListOf(
                Record(
                    {
                        "file": _PATH,
                        "name": _PACKAGE,
                        "version": _ID,
                        "id": _ID,
                        "aliases": ListOf(_ID, MAX_PER_VULNERABILITY),
                        "fix_versions": ListOf(_ID, MAX_PER_VULNERABILITY),
                    }
                ),
                MAX_FINDINGS,
            ),
            "not_evaluated": ListOf(Record({"file": _PATH, "name": _PACKAGE}), MAX_FINDINGS),
            "not_scanned": ListOf(_PATH, MAX_FILES),
        },
    ),
    "GitleaksReport": _ok(
        Tool.GITLEAKS,
        {
            "targets": Record({"commits": Number(), "files": Number()}),
            "findings": ListOf(
                Record(
                    {
                        "rule_id": _ID,
                        "file": _PATH,
                        "line": _LINE,
                        "commit": _COMMIT,
                        "first_commit": _COMMIT,
                        "value": Number(minimum=1),
                        "scan": Choice(("history", "files")),
                    }
                ),
                MAX_FINDINGS,
            ),
            "exclusions": ListOf(
                Record({"commit": _COMMIT, "file": _PATH, "rule_id": _ID, "line": _LINE}), MAX_EXCLUSIONS
            ),
        },
    ),
    "EcrReport": _ok(
        Tool.ECR,
        {
            "tool_version": Choice((IMAGE_TOOL_VERSION,)),
            "images": ListOf(
                Record(
                    {"name": _IMAGE, "commit": _COMMIT, "digest": _DIGEST, "scanned_at": UtcTime(), "total": Number()}
                ),
                MAX_IMAGES,
            ),
            "findings": ListOf(
                Record(
                    {
                        "image": _IMAGE,
                        "package": Nullable(_VISIBLE),
                        "id": _VISIBLE,
                        "severity": Nullable(Choice(tuple(s.value for s in Severity))),
                        "versions": ListOf(_VISIBLE, MAX_IMAGE_VERSIONS),
                        "rows": Number(minimum=1),
                    }
                ),
                MAX_FINDINGS,
            ),
        },
    ),
    "FailedReport": Record(
        {
            "schema_version": Choice((SCHEMA_VERSION,)),
            "tool": Choice(tuple(tool.value for tool in Tool)),
            "tool_version": Text(max_length=64),
            "result": Choice(("failed",)),
            "reason": Choice(tuple(reason.value for reason in FailureReason)),
        },
        optional=frozenset({"tool_version"}),
    ),
}
_OK_SHAPES = {
    Tool.CHECKOV: "CheckovReport",
    Tool.PIP_AUDIT: "PipAuditReport",
    Tool.GITLEAKS: "GitleaksReport",
    Tool.ECR: "EcrReport",
}
FIELD_PATHS = frozenset(path for shape in SHAPES.values() for path in shape.paths("$"))


class CheckovTarget(TypedDict):
    path: str
    files: list[str]
    results: int


class CheckovFinding(TypedDict):
    check_id: str
    check_name: str
    file_path: str
    resource: str
    status: Literal["FAILED", "REJECTED-SKIP", "EXCEPTED"]
    line: int


class RuleSeverity(TypedDict):
    check_id: str
    severity: Literal["critical", "high", "medium", "low"]


class CheckovNotEvaluated(TypedDict):
    check_id: str
    file_path: str
    resource: str


class CheckovReport(TypedDict):
    schema_version: int
    tool: Literal["checkov"]
    tool_version: str
    result: Literal["ok"]
    targets: list[CheckovTarget]
    rules_run: list[str]
    findings: list[CheckovFinding]
    severities: list[RuleSeverity]
    not_evaluated: list[CheckovNotEvaluated]
    not_scanned: list[str]


class PipAuditTarget(TypedDict):
    path: str
    packages: int


class PipAuditFinding(TypedDict):
    file: str
    name: str
    version: str
    id: str
    aliases: list[str]
    fix_versions: list[str]


class PipAuditNotEvaluated(TypedDict):
    file: str
    name: str


class PipAuditReport(TypedDict):
    schema_version: int
    tool: Literal["pip-audit"]
    tool_version: str
    result: Literal["ok"]
    targets: list[PipAuditTarget]
    findings: list[PipAuditFinding]
    not_evaluated: list[PipAuditNotEvaluated]
    not_scanned: list[str]


class GitleaksTargets(TypedDict):
    commits: int
    files: int


class GitleaksFinding(TypedDict):
    rule_id: str
    file: str
    line: int
    commit: str
    first_commit: str
    value: int
    scan: Literal["history", "files"]


class GitleaksExclusion(TypedDict):
    commit: str
    file: str
    rule_id: str
    line: int


class GitleaksReport(TypedDict):
    schema_version: int
    tool: Literal["gitleaks"]
    tool_version: str
    result: Literal["ok"]
    targets: GitleaksTargets
    findings: list[GitleaksFinding]
    exclusions: list[GitleaksExclusion]


class EcrImage(TypedDict):
    name: str
    commit: str
    digest: str
    scanned_at: str
    total: int


class EcrFinding(TypedDict):
    image: str
    package: str | None
    id: str
    severity: Literal["critical", "high", "medium", "low", "informational"] | None
    versions: list[str]
    rows: int


class EcrReport(TypedDict):
    schema_version: int
    tool: Literal["ecr"]
    tool_version: Literal["basic-1"]
    result: Literal["ok"]
    images: list[EcrImage]
    findings: list[EcrFinding]


class FailedReport(TypedDict):
    schema_version: int
    tool: Literal["checkov", "pip-audit", "gitleaks", "ecr"]
    tool_version: NotRequired[str]
    result: Literal["failed"]
    reason: str


type Report = CheckovReport | PipAuditReport | GitleaksReport | EcrReport | FailedReport


def _refuse_constant(_: str) -> None:
    raise ValueError


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError
    return found


def load_json(data: bytes) -> object:
    """Strict JSON: UTF-8, no repeated keys, no NaN or Infinity. Raises `ValueError` without the content."""
    try:
        loaded: object = json.loads(
            data.decode("utf-8"), parse_constant=_refuse_constant, object_pairs_hook=_unique_keys
        )
    except ValueError, RecursionError:
        raise ValueError("not strict JSON") from None
    return loaded


def parse_report(data: bytes, tool: Tool) -> Report:
    """The report of an open (not compressed) body, sent for `tool`."""
    if len(data) > MAX_OPEN_BYTES:
        raise ReportError(FailureReason.TOO_LARGE)
    try:
        loaded = load_json(data)
    except ValueError:
        raise ReportError(FailureReason.BAD_JSON) from None
    if not isinstance(loaded, dict):
        raise ReportError(FailureReason.BAD_SCHEMA)
    if not isinstance(loaded.get("tool"), str):
        raise ReportError(FailureReason.BAD_SCHEMA, "tool")
    if loaded["tool"] != tool.value:
        raise ReportError(FailureReason.UNSUPPORTED_TOOL, "tool")
    shape = SHAPES["FailedReport" if loaded.get("result") == "failed" else _OK_SHAPES[tool]]
    try:
        shape.check(loaded, "$")
    except ShapeError as error:
        raise ReportError(FailureReason.BAD_SCHEMA, error.path) from None
    parsed = cast("Report", loaded)
    if parsed["result"] == "ok" and parsed["tool"] == "ecr":
        _check_images(parsed)
    return parsed


def _check_images(report: EcrReport) -> None:
    """What the shape cannot say: nothing is repeated, each finding names a listed image and no row is lost."""
    rows = {image["name"]: 0 for image in report["images"]}
    if len(rows) != len(report["images"]):
        raise ReportError(FailureReason.BAD_SCHEMA, "images[].name")
    seen: set[tuple[str, str, str]] = set()
    for finding in report["findings"]:
        if finding["image"] not in rows:
            raise ReportError(FailureReason.BAD_SCHEMA, "findings[].image")
        key = (finding["image"], finding["package"] or "", finding["id"])
        if key in seen:
            raise ReportError(FailureReason.BAD_SCHEMA, "findings[]")
        seen.add(key)
        rows[finding["image"]] += finding["rows"]
    if any(rows[image["name"]] != image["total"] for image in report["images"]):
        raise ReportError(FailureReason.BAD_SCHEMA, "images[].total")


def check_scan_times(report: Report, now: datetime) -> None:
    """The age of the scans of the images, when a report arrives. Only the reception checks it: a stored report is
    read again for up to a year."""
    if report["result"] == "failed" or report["tool"] != "ecr":
        return
    for image in report["images"]:
        age = now - datetime.fromisoformat(image["scanned_at"])
        if age > MAX_IMAGE_SCAN_AGE:
            raise ReportError(FailureReason.OLD_RESULT, "images[].scanned_at")
        if -age > MAX_IMAGE_SCAN_AHEAD:
            raise ReportError(FailureReason.BAD_SCHEMA, "images[].scanned_at")


def failed_mark(tool: Tool, reason: FailureReason) -> bytes:
    """What is stored in place of a report that was refused."""
    mark = {"schema_version": SCHEMA_VERSION, "tool": tool.value, "result": "failed", "reason": reason.value}
    return json.dumps(mark).encode()


def text_fields(report: Report) -> Iterator[tuple[str, Kind, str]]:
    """Every free text of a parsed report, with its field path and kind (fixed words of the contract are left out)."""
    shape = SHAPES["FailedReport" if report["result"] == "failed" else _OK_SHAPES[Tool(report["tool"])]]
    return shape.texts(report, "$")


def is_empty_scope(report: Report, allow_empty: frozenset[Tool]) -> bool:
    """Whether an `ok` report looked at nothing, so it proves nothing. Gitleaks can never be empty."""
    if report["result"] == "failed":
        return False
    if report["tool"] == "gitleaks":
        return not (report["targets"]["commits"] and report["targets"]["files"])
    if Tool(report["tool"]) in allow_empty:
        return False
    if report["tool"] == "ecr":
        return not report["images"]
    if report["tool"] == "pip-audit":
        return not report["targets"] or not all(target["packages"] for target in report["targets"])
    folders = report["targets"]
    return not all(folder["files"] for folder in folders) or not sum(folder["results"] for folder in folders)


def report_schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Report of a sending step",
        "$comment": "Generated from SHAPES of findings_tracker/domain/report.py; do not edit by hand.",
        "oneOf": [shape.schema() for shape in SHAPES.values()],
    }


@dataclass(frozen=True, order=True)
class ScanOrder:
    """Order of the scans of one stream; its text sorts in the same way."""

    epoch: int
    run_number: int
    run_attempt: int

    def __str__(self) -> str:
        return f"{self.epoch:04d}-{self.run_number:010d}-{self.run_attempt:04d}"


_REPORT_KEY = re.compile(r"reports/(T?[0-9]+)/([a-z-]+)/([0-9]{4})-([0-9]{10})-([0-9]{4})\.json\.gz")


def report_key(stream_key: str, tool: Tool, order: ScanOrder) -> str:
    return f"reports/{stream_key}/{tool}/{order}.json.gz"


def parse_report_key(key: str) -> tuple[str, Tool, ScanOrder] | None:
    found = _REPORT_KEY.fullmatch(key)
    if not found or found[2] not in {tool.value for tool in Tool}:
        return None
    return found[1], Tool(found[2]), ScanOrder(int(found[3]), int(found[4]), int(found[5]))
