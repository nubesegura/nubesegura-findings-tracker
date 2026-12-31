"""Who sends a report, decided only from the verified claims of the GitHub token.

API Gateway has already checked issuer, audience, signature and dates; the audience is checked again here, as the
exact text. A list, also written as text, is refused: how API Gateway hands over `aud` is confirmed in check C9. Any
claim that is missing, empty or different from what is expected refuses the sender. The repository name is never
compared: the numeric IDs identify it, so a rename changes nothing and a private repository needs no name in the public
list.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import AUDIENCE, ScanOrder, Tool

ALLOWED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})

# The question for the exceptions has its own audience: the token that asks cannot send. It only reads, so a pull
# request may ask too, from any ref and workflow file.
EXCEPTIONS_AUDIENCE = "nubesegura-findings-tracker-exceptions"
ASKING_EVENTS = ALLOWED_EVENTS | {"pull_request"}

# The widths of `ScanOrder` limit the run number and attempt.
_NUMBER = re.compile(r"[1-9][0-9]{0,19}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_MAX_RUN_NUMBER = 9_999_999_999
_MAX_RUN_ATTEMPT = 9999


class ClaimCode(StrEnum):
    MISSING_CLAIM = "missing_claim"
    BAD_CLAIM = "bad_claim"
    BAD_AUDIENCE = "bad_audience"
    NOT_LISTED = "repository_not_listed"
    BAD_TOOL = "tool_not_registered"
    BAD_REF = "bad_ref"
    BAD_EVENT = "bad_event"
    BAD_WORKFLOW = "bad_workflow"


class ClaimError(Exception):
    """A refused sender: a closed code, never the value of a claim."""

    def __init__(self, code: ClaimCode) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Sender:
    repository: Repository
    tool: Tool
    commit: str
    run_id: str
    order: ScanOrder


@dataclass(frozen=True)
class Asker:
    repository_id: int
    event: str


def numeric_id(value: object) -> int | None:
    """A positive number written as GitHub writes it in a claim."""
    return int(value) if isinstance(value, str) and _NUMBER.fullmatch(value) else None


def _text(claims: Mapping[str, object], name: str) -> str:
    value = claims.get(name)
    if value is None or value == "":
        raise ClaimError(ClaimCode.MISSING_CLAIM)
    if not isinstance(value, str):
        raise ClaimError(ClaimCode.BAD_CLAIM)
    return value


def _number(claims: Mapping[str, object], name: str, maximum: int | None = None) -> int:
    found = numeric_id(_text(claims, name))
    if found is None or (maximum is not None and found > maximum):
        raise ClaimError(ClaimCode.BAD_CLAIM)
    return found


def _registered_tool(repository: Repository, tool_name: object) -> Tool:
    for tool in repository.workflows:
        if tool.value == tool_name:
            return tool
    raise ClaimError(ClaimCode.BAD_TOOL)


def authorize(claims: Mapping[str, object], tool_name: object, registry: Registry, today: date) -> Sender:
    """The sender of a report of `tool_name`, or `ClaimError`."""
    if _text(claims, "aud") != AUDIENCE:
        raise ClaimError(ClaimCode.BAD_AUDIENCE)
    repository = registry.find(_number(claims, "repository_owner_id"), _number(claims, "repository_id"), today)
    if repository is None:
        raise ClaimError(ClaimCode.NOT_LISTED)
    tool = _registered_tool(repository, tool_name)
    ref = f"refs/heads/{repository.branch}"
    if (_text(claims, "ref"), _text(claims, "ref_type")) != (ref, "branch"):
        raise ClaimError(ClaimCode.BAD_REF)
    if _text(claims, "event_name") not in ALLOWED_EVENTS:
        raise ClaimError(ClaimCode.BAD_EVENT)
    # "<owner>/<name>/<path>@<ref>": only the path and the ref are compared.
    if _text(claims, "workflow_ref").split("/", 2)[2:] != [f"{repository.workflows[tool]}@{ref}"]:
        raise ClaimError(ClaimCode.BAD_WORKFLOW)
    commit = _text(claims, "sha")
    if not _COMMIT.fullmatch(commit):
        raise ClaimError(ClaimCode.BAD_CLAIM)
    run_id = str(_number(claims, "run_id"))
    order = ScanOrder(
        repository.epoch,
        _number(claims, "run_number", _MAX_RUN_NUMBER),
        _number(claims, "run_attempt", _MAX_RUN_ATTEMPT),
    )
    return Sender(repository, tool, commit, run_id, order)


def authorize_question(claims: Mapping[str, object], registry: Registry, today: date) -> Asker:
    """Who asks for its exceptions, or `ClaimError`."""
    if _text(claims, "aud") != EXCEPTIONS_AUDIENCE:
        raise ClaimError(ClaimCode.BAD_AUDIENCE)
    repository = registry.find(_number(claims, "repository_owner_id"), _number(claims, "repository_id"), today)
    if repository is None:
        raise ClaimError(ClaimCode.NOT_LISTED)
    event = _text(claims, "event_name")
    if event not in ASKING_EVENTS:
        raise ClaimError(ClaimCode.BAD_EVENT)
    return Asker(repository.repository_id, event)
