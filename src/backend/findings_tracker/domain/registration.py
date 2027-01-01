"""The rules of the requests that write exceptions and marks (design 3.1). Those of the reason, the resource, the
branch and the dates are the ones of the controls portal. A refusal names each field and one word, never a value."""

import re
import unicodedata
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import date, timedelta

from findings_tracker.domain.exception_record import RecordType
from findings_tracker.domain.hook_exceptions import (
    LOGICAL_ID,
    STACK_NAME,
    STACK_SET_INSTANCE,
    HookControl,
    KeyParts,
    hook_id,
)
from findings_tracker.domain.identity import (
    CheckovIdentity,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
    package_name,
)
from findings_tracker.domain.report import Choice, Kind, ListOf, Number, Record, ReportError, ShapeError, Text, Tool

# The longest an exception may last after the day it is registered or changed.
MAX_DAYS_AHEAD = 180
REASON_MIN = 10
REASON_MAX = 500
MAX_IDENTIFIERS = 50

_REGISTER_FIELDS = {
    RecordType.SOFTWARE: ("package", "vulnerability"),
    RecordType.CHECKOV: ("rule", "branch", "resource"),
}
_MARK_FIELDS = frozenset({"mark", "finding_id", "finding", "confirmed_not_real", "reason"})
_PACKAGE = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_VULNERABILITY = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}"
_BRANCH = r"\*|[A-Za-z0-9._/@+#-]{1,255}"
_RESOURCE = r"(?! *$)[\x20-\x7e]{1,512}"
_FINDING_ID = r"[0-9a-f]{32}"
_VERSION = r"[1-9][0-9]{0,8}"
_HOOK_VERSION = r"[0-9a-f]{32}"
_HOOK_FIELDS = ("type", "account_id", "region", "stack_name", "control", "logical_id", "last_day", "reason")
_ACCOUNT_ID = r"[0-9]{12}"
_REGION = r"[a-z]{2}(-[a-z]+)+-[0-9]"
# What a key of the table admits.
_MAX_KEY_LENGTH = 1024

_LINE_BREAKS = frozenset("\n\v\f\r\x85\u2028\u2029")
_JOINER = "\u200d"
_HIDDEN_CATEGORIES = ("Cc", "Cf", "Cs")
# A text can be read when it has a letter, a number, a punctuation mark or a symbol, other than these blank ones.
_VISIBLE_CATEGORIES = ("L", "N", "P", "S")
_BLANK_CHARACTERS = frozenset("\u115f\u1160\u2800\u3164\uffa0")

# The finding as the comparison of a scan prints it (design 3.3).
_NAME = Text(max_length=1024)
_FILE = Text(Kind.PATH, forbidden=r"^/|(^|/)\.\.(/|$)")
# More results in one place than this cannot be marked from a paste: the comparison is built in memory.
_COUNT = Number(1, 1000)


def _printed(tool: Tool, fields: Mapping[str, Text | Number | ListOf], *optional: str) -> Record:
    common: dict[str, Text | Number | Choice | ListOf] = {
        "version": Choice((1,)),
        "repository_id": Number(1, 10**12),
        "tool": Choice((tool.value,)),
    }
    return Record(common | dict(fields), frozenset(optional))


_PRINTED = {
    Tool.CHECKOV: _printed(Tool.CHECKOV, {"rule": _NAME, "file": _FILE, "resource": _NAME, "count": _COUNT}),
    Tool.PIP_AUDIT: _printed(
        Tool.PIP_AUDIT,
        {
            "file": _FILE,
            "package": Text(max_length=256),
            "identifiers": ListOf(_NAME, MAX_IDENTIFIERS),
            "versions": ListOf(_NAME, 100),
        },
        "versions",
    ),
    Tool.GITLEAKS: _printed(
        Tool.GITLEAKS,
        {
            "rule": _NAME,
            "file": _FILE,
            "commit": Text(max_length=40, min_length=40, forbidden=r"[^0-9a-f]"),
            "line": Number(),
            "count": _COUNT,
        },
    ),
}


class InvalidRegistrationError(Exception):
    """One word for each field that is wrong."""

    def __init__(self, fields: Mapping[str, str]) -> None:
        super().__init__("not_valid")
        self.fields = dict(fields)


@dataclass(frozen=True)
class Registration:
    """An exception as asked for. A Checkov one has `rule`, `branch` and `resource`; a software one, `package` and
    `vulnerability`."""

    type: RecordType
    repository_id: int
    last_day: date
    reason: str
    rule: str = ""
    branch: str = ""
    resource: str | None = None
    package: str = ""
    vulnerability: str = ""


@dataclass(frozen=True)
class Change:
    version: str
    last_day: date
    reason: str


@dataclass(frozen=True)
class ScannedFinding:
    """A finding printed by a scan, which the portal may not have."""

    repository_id: int
    identity: Identity
    count: int


@dataclass(frozen=True)
class MarkRequest:
    type: RecordType
    reason: str
    # One of the two.
    finding_id: str | None
    scanned: ScannedFinding | None
    confirmed_not_real: bool


def creator_of(user_name: str) -> str:
    """The user name without its domain."""
    return user_name.partition("@")[0]


def _text_problem(value: object) -> str | None:
    """What is wrong with a value before looking at its form."""
    if value is None or value == "":
        return "required"
    return None if isinstance(value, str) else "format"


def _form_problem(value: object, pattern: str) -> str | None:
    return _text_problem(value) or (None if re.fullmatch(pattern, str(value), re.ASCII) else "format")


def _scope_problem(value: object, pattern: str) -> str | None:
    """A value that names what is covered: no wildcard, then its own form."""
    if problem := _text_problem(value):
        return problem
    if "*" in str(value) or "?" in str(value):
        return "wildcard"
    return _form_problem(value, pattern)


def _trimmed(text: str) -> str:
    def blank(char: str) -> bool:
        return char in "\t\n\r" or unicodedata.category(char) == "Zs"

    start, end = 0, len(text)
    while start < end and blank(text[start]):
        start += 1
    while end > start and blank(text[end - 1]):
        end -= 1
    return text[start:end]


def _is_hidden(char: str) -> bool:
    code = ord(char)
    noncharacter = 0xFDD0 <= code <= 0xFDEF or code & 0xFFFE == 0xFFFE
    return noncharacter or unicodedata.category(char) in _HIDDEN_CATEGORIES


def _is_visible(char: str) -> bool:
    return unicodedata.category(char)[0] in _VISIBLE_CATEGORIES and char not in _BLANK_CHARACTERS


def _reason(value: object) -> tuple[str, str | None]:
    """The reason as it is stored, and what is wrong with it."""
    if value is None:
        return "", "required"
    if not isinstance(value, str):
        return "", "format"
    reason = _trimmed(value)
    if not reason:
        return reason, "required"
    if _LINE_BREAKS.intersection(reason):
        return reason, "multiline"
    if _JOINER in reason:
        return reason, "combined_emoji"
    if any(map(_is_hidden, reason)) or not any(map(_is_visible, reason)):
        return reason, "hidden_character"
    if len(reason) < REASON_MIN:
        return reason, "too_short"
    return reason, "too_long" if len(reason) > REASON_MAX else None


def _date_problem(value: object, today: date) -> str | None:
    if problem := _text_problem(value):
        return problem
    text = str(value)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text, re.ASCII):
        return "not_a_date"
    try:
        day = date.fromisoformat(text)
    except ValueError:
        return "not_a_date"
    if day < today:
        return "before_first_date"
    return "after_last_date" if day > today + timedelta(days=MAX_DAYS_AHEAD) else None


def _refuse(problems: Mapping[str, str | None]) -> None:
    found = {name: problem for name, problem in problems.items() if problem}
    if found:
        raise InvalidRegistrationError(found)


def _unknown(body: Mapping[str, object], allowed: Collection[str]) -> str | None:
    return "unknown_field" if set(body) - set(allowed) else None


def registration(
    body: Mapping[str, object], repositories: Collection[int], rules: Collection[str], today: date
) -> Registration:
    """`repositories` are the registered ones; `rules`, those that a stored Checkov scan ran or a finding has."""
    kind = body.get("type")
    if kind not in (RecordType.CHECKOV.value, RecordType.SOFTWARE.value):
        raise InvalidRegistrationError({"type": _text_problem(kind) or "format"})
    type_ = RecordType(str(kind))
    problems: dict[str, str | None] = {
        "body": _unknown(body, ("type", "repository_id", "last_day", "reason", *_REGISTER_FIELDS[type_])),
        "last_day": _date_problem(body.get("last_day"), today),
    }
    reason, problems["reason"] = _reason(body.get("reason"))
    repository_id = body.get("repository_id")
    if type(repository_id) is not int:
        problems["repository_id"] = _text_problem(repository_id) or "format"
    elif repository_id not in repositories:
        problems["repository_id"] = "not_in_catalog"
    if type_ is RecordType.SOFTWARE:
        problems["package"] = _scope_problem(body.get("package"), _PACKAGE)
        problems["vulnerability"] = _scope_problem(body.get("vulnerability"), _VULNERABILITY)
    else:
        rule = body.get("rule")
        problems["rule"] = _text_problem(rule) or (None if rule in rules else "not_in_catalog")
        problems["branch"] = _form_problem(body.get("branch"), _BRANCH)
        # Left out to cover every resource: when it is sent, an empty one is not accepted.
        if "resource" in body:
            resource = body["resource"]
            empty = resource is None or resource == ""
            problems["resource"] = "format" if empty else _scope_problem(resource, _RESOURCE)
    _refuse(problems)
    resource = body.get("resource")
    return Registration(
        type_,
        int(str(repository_id)),
        date.fromisoformat(str(body["last_day"])),
        reason,
        rule=str(body.get("rule", "")),
        branch=str(body.get("branch", "")),
        resource=None if resource is None else str(resource),
        package=package_name(str(body.get("package", ""))),
        vulnerability=str(body.get("vulnerability", "")),
    )


def change(body: Mapping[str, object], today: date) -> Change:
    reason, reason_problem = _reason(body.get("reason"))
    _refuse(
        {
            "body": _unknown(body, ("version", "last_day", "reason")),
            "version": _form_problem(body.get("version"), _VERSION),
            "last_day": _date_problem(body.get("last_day"), today),
            "reason": reason_problem,
        }
    )
    return Change(str(body["version"]), date.fromisoformat(str(body["last_day"])), reason)


def version(body: Mapping[str, object]) -> str:
    """The body of a withdrawal and of an undo."""
    _refuse({"body": _unknown(body, ("version",)), "version": _form_problem(body.get("version"), _VERSION)})
    return str(body["version"])


def _texts(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for each in value for text in _texts(each)]
    return []


def _scanned(value: object) -> ScannedFinding | None:
    """`None` when it is not a finding as a scan prints it."""
    tool = value.get("tool") if isinstance(value, dict) else None
    # The images have no mark, so no form of a printed finding.
    if not isinstance(value, dict) or tool not in tuple(_PRINTED):
        return None
    try:
        _PRINTED[Tool(tool)].check(value, "$")
    except ShapeError, ReportError:
        return None
    if any(_is_hidden(char) for item in value.values() for text in _texts(item) for char in text):
        return None
    identity: Identity
    match Tool(tool):
        case Tool.CHECKOV:
            identity = CheckovIdentity(value["rule"], value["file"], value["resource"], 1)
        case Tool.PIP_AUDIT:
            if not value["identifiers"]:
                return None
            identity = PipAuditIdentity(value["file"], package_name(value["package"]), frozenset(value["identifiers"]))
        case Tool.GITLEAKS:
            identity = GitleaksIdentity(
                value["rule"], value["file"], value["commit"], frozenset(), 1, False, value["line"]
            )
    return ScannedFinding(value["repository_id"], identity, value.get("count", 1))


def mark(body: Mapping[str, object]) -> MarkRequest:
    kind = body.get("mark")
    if kind not in (RecordType.FALSE_POSITIVE.value, RecordType.REVOKED.value):
        raise InvalidRegistrationError({"mark": _text_problem(kind) or "format"})
    reason, reason_problem = _reason(body.get("reason"))
    problems: dict[str, str | None] = {"body": _unknown(body, _MARK_FIELDS), "reason": reason_problem}
    confirmed = body.get("confirmed_not_real", False)
    if not isinstance(confirmed, bool):
        problems["confirmed_not_real"] = "format"
    finding_id, scanned = body.get("finding_id"), None
    if ("finding_id" in body) == ("finding" in body):
        problems["finding_id"] = "required" if "finding" not in body else "format"
    elif "finding_id" in body:
        problems["finding_id"] = _form_problem(finding_id, _FINDING_ID)
    else:
        scanned = _scanned(body["finding"])
        problems["finding"] = None if scanned else "format"
    _refuse(problems)
    return MarkRequest(RecordType(str(kind)), reason, None if scanned else str(finding_id), scanned, confirmed is True)


@dataclass(frozen=True)
class HookRegistration:
    account_id: str
    key: KeyParts
    last_day: date
    reason: str


@dataclass(frozen=True)
class HookChange:
    """What a change or a withdrawal of a hook exception names; only a change has `last_day` and `reason`."""

    version: str
    account_id: str
    exception_key: str
    last_day: date = date.min
    reason: str = ""


def hook_registration(body: Mapping[str, object], controls: Mapping[str, HookControl], today: date) -> HookRegistration:
    control_id = body.get("control")
    control = controls.get(control_id) if isinstance(control_id, str) else None
    problems: dict[str, str | None] = {
        "body": _unknown(body, _HOOK_FIELDS),
        "account_id": _scope_problem(body.get("account_id"), _ACCOUNT_ID),
        "region": _scope_problem(body.get("region"), _REGION),
        "stack_name": _scope_problem(body.get("stack_name"), STACK_NAME),
        "control": _text_problem(control_id) or (None if control else "not_in_catalog"),
        "last_day": _date_problem(body.get("last_day"), today),
    }
    reason, problems["reason"] = _reason(body.get("reason"))
    if control:
        problems["region"] = problems["region"] or (None if body["region"] in control.regions else "not_in_catalog")
        if not control.whole_stack:
            problems["logical_id"] = _scope_problem(body.get("logical_id"), LOGICAL_ID)
        elif "logical_id" in body:
            problems["logical_id"] = "format"
    _refuse(problems)
    assert control  # noqa: S101 - without it there is a problem
    name = str(body["stack_name"])
    instance = re.fullmatch(STACK_SET_INSTANCE, name)
    logical_id = None if control.whole_stack else str(body["logical_id"])
    key = KeyParts(str(body["region"]), instance[1] if instance else name, control.control_id, logical_id)
    return HookRegistration(str(body["account_id"]), key, date.fromisoformat(str(body["last_day"])), reason)


def _hook_scope(body: Mapping[str, object], record_id: str) -> tuple[str, str]:
    """The two keys of the item, which must be those of the address."""
    scope = body.get("scope")
    if isinstance(scope, dict) and set(scope) == {"account_id", "exception_key"}:
        account_id, exception_key = scope["account_id"], scope["exception_key"]
        texts = all(isinstance(each, str) and 0 < len(each) <= _MAX_KEY_LENGTH for each in (account_id, exception_key))
        if texts and hook_id(account_id, exception_key) == record_id:
            return account_id, exception_key
    raise InvalidRegistrationError({"scope": "format"})


def hook_change(body: Mapping[str, object], record_id: str, today: date) -> HookChange:
    reason, reason_problem = _reason(body.get("reason"))
    _refuse(
        {
            "body": _unknown(body, ("version", "last_day", "reason", "scope")),
            "version": _form_problem(body.get("version"), _HOOK_VERSION),
            "last_day": _date_problem(body.get("last_day"), today),
            "reason": reason_problem,
        }
    )
    account_id, exception_key = _hook_scope(body, record_id)
    last_day = date.fromisoformat(str(body["last_day"]))
    return HookChange(str(body["version"]), account_id, exception_key, last_day, reason)


def hook_withdrawal(body: Mapping[str, object], record_id: str) -> HookChange:
    _refuse(
        {
            "body": _unknown(body, ("version", "scope")),
            "version": _form_problem(body.get("version"), _HOOK_VERSION),
        }
    )
    return HookChange(str(body["version"]), *_hook_scope(body, record_id))
