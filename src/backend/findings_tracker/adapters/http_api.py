"""The requests and answers of the portal (HTTP API, payload 2.0): identity, authorization and the access record.

The API has already verified the signature, the issuer, the audience and the expiry of the token; the function checks
again what tells an ID token of this portal apart. An answer that refuses carries no data and says nothing about why.
"""

import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from findings_tracker.application.authorize import Authorizer, IdentityUnavailableError
from findings_tracker.application.read_state import ListedRepository, State
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.report import Severity
from findings_tracker.domain.repository_state import ToolStatus

# Cognito names a federated user `<provider>_<name in the provider>`.
PROVIDER_PREFIX = "IdentityCenter_"
# The only kind of token that carries the user name.
REQUIRED_USE = "id"
_CODES = {200: "ok", 401: "unauthorized", 403: "forbidden", 500: "error", 503: "unavailable"}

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


def _caller(event: object, client_id: str) -> Caller | None:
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


def serve(
    event: object,
    *,
    route: str,
    client_id: str,
    authorizer: Authorizer,
    produce: Callable[[], Mapping[str, object]],
    log: logging.Logger,
) -> Response:
    """Authorize first; `produce` is the only path to the data."""
    fields: dict[str, object] = {"route": route, "reference": _map(event, "requestContext").get("requestId")}
    status = 200
    level = logging.INFO
    body: Mapping[str, object] = {}
    try:
        caller = _caller(event, client_id)
        if caller is None:
            status = 401
        else:
            fields |= {"user": caller.subject, "signed_in": caller.signed_in}
            if caller.user_name is None or not authorizer.allows(caller.user_name):
                status = 403
            else:
                body = produce()
    except (IdentityUnavailableError, StoreUnavailableError) as error:
        status, level = 503, logging.ERROR
        fields["reason"] = str(error) or type(error).__name__
    except Exception as error:
        # Only the type: the message of an unexpected error can quote the data.
        status, level = 500, logging.ERROR
        fields["error"] = type(error).__name__
    log.log(level, "access", extra=fields | {"result": _CODES[status]})
    return _response(200, body) if status == 200 else refusal(status, event)


def _time(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _tool(status: ToolStatus) -> dict[str, object]:
    return {
        "tool": status.tool.value,
        "state": status.state.value,
        "last_scan_at": _time(status.last_scan.at) if status.last_scan else None,
        "last_success_at": _time(status.last_success_at),
        "old_by_days": status.old_by_days,
    }


def _repository(listed: ListedRepository) -> dict[str, object]:
    open_by_severity = listed.status.open_by_severity
    return {
        "repository_id": listed.repository_id,
        "name": listed.name,
        "state": listed.status.state.value,
        "open_by_severity": {s.value if s else "no_severity": open_by_severity.get(s, 0) for s in (*Severity, None)},
        "tools": [_tool(status) for status in listed.status.tools],
    }


def state_body(state: State) -> Mapping[str, object]:
    """The answer of `GET /api/state`; the repositories are already in the order of the list."""
    return {"generated_at": _time(state.at), "repositories": [_repository(each) for each in state.repositories]}
