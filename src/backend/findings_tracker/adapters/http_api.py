"""The requests and answers of the portal (HTTP API, payload 2.0): identity, authorization, parameters and the
access record.

The API has already verified the signature, the issuer, the audience and the expiry of the token; the function checks
again what tells an ID token of this portal apart. An answer that refuses carries no data and says nothing about why.
"""

import base64
import json
import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from findings_tracker.application.authorize import Authorizer, IdentityUnavailableError
from findings_tracker.application.read_findings import (
    Filters,
    FindingDetail,
    FindingPage,
    ScanPage,
    ShownFinding,
    ShownScan,
)
from findings_tracker.application.read_report import (
    InvalidParameterError,
    NotFoundError,
    ReportDeletedError,
    ReportNotKeptError,
)
from findings_tracker.application.read_state import ListedRepository, State
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.coverage import Result
from findings_tracker.domain.exception_record import CoverEvent
from findings_tracker.domain.history import Event, Status
from findings_tracker.domain.identity import CheckovIdentity, EcrIdentity, GitleaksIdentity, PipAuditIdentity
from findings_tracker.domain.report import ScanOrder, Severity, Tool
from findings_tracker.domain.repository_state import ToolState, ToolStatus

# Cognito names a federated user `<provider>_<name in the provider>`.
PROVIDER_PREFIX = "IdentityCenter_"
# The only kind of token that carries the user name.
REQUIRED_USE = "id"
_CODES = {200: "ok", 401: "unauthorized", 403: "forbidden", 500: "error", 503: "unavailable"}
# What the caller asked for cannot be given; only an authorized one gets this far.
_REQUEST_ERRORS: Mapping[type[Exception], tuple[int, str]] = {
    InvalidParameterError: (400, "bad_request"),
    NotFoundError: (404, "not_found"),
    ReportNotKeptError: (404, "not_kept"),
    ReportDeletedError: (410, "deleted"),
}
_NO_SEVERITY = "no_severity"
# A Lambda answer admits 6 MB: a page of the list closes before this, whatever the texts of its findings.
MAX_LIST_BYTES = 5_000_000
_FINDING_STATES: Mapping[str, Status | Result] = {each.value: each for each in (*Status, *Result)}
_SEVERITIES = {severity.value: severity for severity in Severity}
_TOOLS = {tool.value: tool for tool in Tool}
_REPOSITORY_ID = r"[1-9][0-9]{0,12}"
_FINDING_ID = r"[0-9a-f]{32}"
_ORDER = r"([0-9]{4})-([0-9]{10})-([0-9]{4})"
_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,15}\+00:00"
_FINDING_CURSOR = rf"(?:[1-5]|45)#{_TIME}#{_FINDING_ID}"
_SCAN_CURSOR = rf"{_TIME}#T?{_REPOSITORY_ID}#[a-z-]{{1,20}}"

Response = dict[str, Any]
App = Callable[[object], Response]


@dataclass(frozen=True)
class Caller:
    # Opaque: the only thing of the user that is recorded.
    subject: str
    signed_in: str | None
    # `None` when the token is not of a user of Identity Center.
    user_name: str | None


def _map(value: object, *names: str) -> Mapping[str, object]:
    """The object at `names` inside `value`, or an empty one."""
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _signed_in(value: object) -> str | None:
    try:
        return datetime.fromtimestamp(int(str(value)), UTC).isoformat()
    except ValueError, OverflowError, OSError:
        return None


def caller_of(event: object, client_id: str) -> Caller | None:
    """From the claims that the authorizer verified; nothing comes from headers, query or body."""
    claims = _map(event, "requestContext", "authorizer", "jwt", "claims")
    subject, name = claims.get("sub"), claims.get("cognito:username")
    if claims.get("token_use") != REQUIRED_USE or claims.get("aud") != client_id:
        return None
    if not isinstance(subject, str) or not subject:
        return None
    user_name = name.removeprefix(PROVIDER_PREFIX) if isinstance(name, str) and name.startswith(PROVIDER_PREFIX) else ""
    return Caller(subject, _signed_in(claims.get("auth_time")), user_name or None)


def _response(status: int, body: Mapping[str, object]) -> Response:
    headers = {"content-type": "application/json", "cache-control": "no-store"}
    return {"statusCode": status, "headers": headers, "body": json.dumps(body, separators=(",", ":"))}


def refusal(status: int, event: object) -> Response:
    """401 and 403 have one body each. A failure also carries the reference of the request, to be found in the log."""
    body: dict[str, object] = {"code": _CODES[status]}
    if status >= 500:
        body["reference"] = _map(event, "requestContext").get("requestId")
    return _response(status, body)


@dataclass(frozen=True)
class Download:
    """A stored gzip, sent as it is."""

    body: bytes
    filename: str

    def response(self) -> Response:
        headers = {
            "content-type": "application/json",
            "content-encoding": "gzip",
            "content-disposition": f'attachment; filename="{self.filename}"',
            "cache-control": "no-store",
        }
        body = base64.b64encode(self.body).decode("ascii")
        return {"statusCode": 200, "headers": headers, "body": body, "isBase64Encoded": True}


def serve(
    event: object,
    *,
    route: str,
    client_id: str,
    authorizer: Authorizer,
    produce: Callable[[], Mapping[str, object] | Download],
    log: logging.Logger,
    about: Mapping[str, object] | None = None,
) -> Response:
    """Authorize first; `produce` is the only path to the data. `about` is added to the access record and `produce` may
    fill it, only with values that it has checked."""
    fields: dict[str, object] = {"route": route, "reference": _map(event, "requestContext").get("requestId")}
    status = 200
    level = logging.INFO
    result = ""
    body: Mapping[str, object] | Download = {}
    try:
        caller = caller_of(event, client_id)
        if caller is None:
            status = 401
        else:
            fields |= {"user": caller.subject, "signed_in": caller.signed_in}
            if caller.user_name is None or not authorizer.allows(caller.user_name):
                status = 403
            else:
                body = produce()
    except tuple(_REQUEST_ERRORS) as error:
        status, result = _REQUEST_ERRORS[type(error)]
    except (IdentityUnavailableError, StoreUnavailableError) as error:
        status, level = 503, logging.ERROR
        fields["reason"] = str(error) or type(error).__name__
    except Exception as error:
        # Only the type: the message of an unexpected error can quote the data.
        status, level = 500, logging.ERROR
        fields["error"] = type(error).__name__
    log.log(level, "access", extra=fields | dict(about or {}) | {"result": result or _CODES[status]})
    if result:
        return _response(status, {"code": result})
    if status != 200:
        return refusal(status, event)
    return body.response() if isinstance(body, Download) else _response(200, body)


def _time(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _tool(status: ToolStatus) -> dict[str, object]:
    scan = status.last_scan
    # Only a failed scan of the images says why here.
    failed_images = status.tool is Tool.ECR and status.state is ToolState.FAILED
    return {
        "tool": status.tool.value,
        "state": status.state.value,
        "last_scan_at": _time(status.last_scan.at) if status.last_scan else None,
        "last_success_at": _time(status.last_success_at),
        "old_by_days": status.old_by_days,
        "reason": scan.reason.value if failed_images and scan and scan.reason else None,
        "old_since": _time(status.old_since),
    }


def _repository(listed: ListedRepository) -> dict[str, object]:
    open_by_severity = listed.status.open_by_severity
    return {
        "repository_id": listed.repository_id,
        "name": listed.name,
        "state": listed.status.state.value,
        "open_by_severity": {s.value if s else "no_severity": open_by_severity.get(s, 0) for s in (*Severity, None)},
        "covered": {result.value: listed.covered.get(result, 0) for result in Result},
        "tools": [_tool(status) for status in listed.status.tools],
    }


def state_body(state: State) -> Mapping[str, object]:
    """The answer of `GET /api/state`; the repositories are already in the order of the list."""
    return {"generated_at": _time(state.at), "repositories": [_repository(each) for each in state.repositories]}


def _matched(value: object, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise InvalidParameterError
    return value


def _one_of[T](value: object, allowed: Mapping[str, T]) -> T:
    if not isinstance(value, str) or value not in allowed:
        raise InvalidParameterError
    return allowed[value]


def query_of(event: object, *allowed: str) -> Mapping[str, object]:
    """The query parameters, all of them known to the route."""
    query = _map(event, "queryStringParameters")
    if not query.keys() <= set(allowed):
        raise InvalidParameterError
    return query


def _selection(query: Mapping[str, object]) -> tuple[int | None, Tool | None]:
    repository = int(_matched(query["repository"], _REPOSITORY_ID)) if "repository" in query else None
    return repository, _one_of(query["tool"], _TOOLS) if "tool" in query else None


def findings_query(event: object) -> tuple[Filters, str | None]:
    query = query_of(event, "repository", "tool", "severity", "state", "cursor")
    repository, tool = _selection(query)
    severity = None
    without = query.get("severity") == _NO_SEVERITY
    if "severity" in query and not without:
        severity = _one_of(query["severity"], _SEVERITIES)
    status = covered = None
    if "state" in query:
        state = _one_of(query["state"], _FINDING_STATES)
        covered = state if isinstance(state, Result) else None
        status = state if isinstance(state, Status) else None
    cursor = _matched(query["cursor"], _FINDING_CURSOR) if "cursor" in query else None
    return Filters(repository, tool, severity, without, status, covered), cursor


def scans_query(event: object) -> tuple[int | None, Tool | None, str | None]:
    query = query_of(event, "repository", "tool", "cursor")
    cursor = _matched(query["cursor"], _SCAN_CURSOR) if "cursor" in query else None
    return *_selection(query), cursor


def finding_path(event: object) -> str:
    query_of(event)
    return _matched(_map(event, "pathParameters").get("id"), _FINDING_ID)


def report_path(event: object) -> tuple[int, Tool, ScanOrder]:
    query_of(event)
    path = _map(event, "pathParameters")
    repository = int(_matched(path.get("repository_id"), _REPOSITORY_ID))
    tool = _one_of(path.get("tool"), _TOOLS)
    order = _matched(path.get("order"), _ORDER)
    return repository, tool, ScanOrder(*map(int, order.split("-")))


def finding_row(shown: ShownFinding) -> dict[str, object]:
    finding, identity = shown.finding, shown.finding.identity
    attributes = finding.attributes
    file: str | None = None
    resource: str | None = None
    package: str | None = None
    image: str | None = None
    match identity:
        case CheckovIdentity():
            rule, file, resource = identity.rule, identity.file, identity.resource
        case PipAuditIdentity():
            rule, file, package = min(identity.identifiers), identity.file, identity.package
        case GitleaksIdentity():
            rule, file = identity.rule, identity.file
        case EcrIdentity():
            rule, package, image = identity.vulnerability, identity.package or None, identity.image
    return {
        "finding_id": finding.finding_id,
        "repository_id": shown.repository_id,
        "repository": shown.repository,
        "tool": shown.tool.value,
        "rule": rule,
        "rule_name": attributes.rule_name,
        "severity": finding.severity and finding.severity.value,
        "state": shown.cover.type.result.value if shown.cover else finding.status.value,
        "file": file,
        "line": attributes.line,
        "resource": resource,
        "package": package,
        "versions": list(attributes.versions),
        "fix_versions": list(attributes.fix_versions),
        "check_status": attributes.check_status,
        "days_open": shown.days_open,
        "overdue": shown.overdue,
        "opened_at": _time(finding.opened_at),
        "open_since": _time(finding.open_since),
        "solved_at": _time(finding.solved_at),
        "cover": {
            "id": shown.cover.id,
            "type": shown.cover.type.value,
            "until": shown.cover.until.isoformat() if shown.cover.until else None,
        }
        if shown.cover
        else None,
        "days_left": shown.days_left,
        "image": image,
    }


def _event(event: Event | CoverEvent) -> dict[str, object]:
    """An event of a scan has its commit; one of an exception or a mark, the date that it gives."""
    until = event.until if isinstance(event, CoverEvent) else None
    return {
        "type": event.type.value,
        "at": _time(event.at),
        "commit": None if isinstance(event, CoverEvent) else event.commit,
        "tool_version": None if isinstance(event, CoverEvent) else event.tool_version,
        "until": until.isoformat() if until else None,
        "cause": None if isinstance(event, CoverEvent) else event.cause and event.cause.value,
    }


def findings_body(page: FindingPage) -> Mapping[str, object]:
    rows: list[dict[str, object]] = []
    size, following = 0, page.next
    for shown in page.findings:
        row = finding_row(shown)
        # Written twice as JSON: the body, and then the body as a text of the answer of the function.
        size += len(json.dumps(json.dumps(row)))
        if rows and size > MAX_LIST_BYTES:
            following = page.positions[len(rows) - 1]
            break
        rows.append(row)
    return {"generated_at": _time(page.at), "total": page.total, "findings": rows, "next": following}


def finding_body(detail: FindingDetail) -> Mapping[str, object]:
    finding = detail.shown.finding
    identity = finding.identity
    image = detail.image
    return finding_row(detail.shown) | {
        "identifiers": sorted(identity.identifiers) if isinstance(identity, PipAuditIdentity) else [],
        "opened_commit": finding.opened_commit,
        "solved_commit": finding.solved_commit,
        "last_seen": _time(detail.last_seen),
        "image_commit": image.commit if image else None,
        "image_digest": image.digest if image else None,
        "image_scanned_at": _time(image.scanned_at) if image else None,
        "history": [_event(each) for each in detail.events],
        "count": detail.count,
    }


def _scan(shown: ShownScan) -> dict[str, object]:
    scan = shown.scan
    return {
        "repository_id": shown.repository_id,
        "repository": shown.repository,
        "tool": shown.tool.value,
        "run": str(scan.order),
        "at": _time(scan.at),
        "commit": scan.commit,
        "tool_version": scan.tool_version,
        "outcome": scan.outcome.value,
        "reason": scan.reason and scan.reason.value,
        "findings_count": scan.findings_count,
        "report": shown.report.value,
    }


def scans_body(page: ScanPage) -> Mapping[str, object]:
    return {"scans": [_scan(each) for each in page.scans], "next": page.next}
