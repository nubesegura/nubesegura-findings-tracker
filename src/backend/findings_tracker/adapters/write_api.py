"""The requests and answers of the writes of exceptions and marks (design 3.1 and 4): identity, live group, origin,
a small JSON body, and one code for each refusal. Any failure that is not surely without effect is `not_confirmed`."""

import base64
import json
import logging
import re
from collections.abc import Callable, Mapping

from findings_tracker.adapters.exceptions_api import exception_body
from findings_tracker.adapters.http_api import Caller, Response, caller_of, finding_row
from findings_tracker.application.authorize import Authorizer, IdentityUnavailableError
from findings_tracker.application.manage_exceptions import (
    ChangedError,
    CoveredError,
    DuplicateError,
    NotConfirmedError,
    Reviewed,
    UnavailableError,
    Written,
)
from findings_tracker.application.read_findings import PAGE_SIZE
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.coverage import values_of
from findings_tracker.domain.registration import InvalidRegistrationError

MAX_BODY_BYTES = 8192
_RECORD_ID = r"[0-9a-f]{32}"
# The exception of a hook starts with `h`.
_HOOK_OR_RECORD_ID = rf"h?{_RECORD_ID}"


class _Refused(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status, self.code = status, code


def _response(status: int, body: Mapping[str, object]) -> Response:
    headers = {"content-type": "application/json", "cache-control": "no-store"}
    return {"statusCode": status, "headers": headers, "body": json.dumps(body, separators=(",", ":"))}


def _body(event: Mapping[str, object], headers: Mapping[str, object]) -> Mapping[str, object]:
    content_type = str(headers.get("content-type", "")).partition(";")[0].strip().lower()
    if content_type != "application/json":
        raise _Refused(415, "bad_request")
    # The edge checks both; the address of the API does not pass it.
    if "transfer-encoding" in headers or event.get("queryStringParameters"):
        raise _Refused(400, "bad_request")
    text = event.get("body")
    if not isinstance(text, str) or not text:
        raise _Refused(400, "bad_request")
    try:
        raw = base64.b64decode(text, validate=True) if event.get("isBase64Encoded") else text.encode()
        if len(raw) > MAX_BODY_BYTES:
            raise _Refused(413, "bad_request")
        loaded: object = json.loads(raw.decode("utf-8"))
    except ValueError, RecursionError:
        raise _Refused(400, "bad_request") from None
    if not isinstance(loaded, dict):
        raise _Refused(400, "bad_request")
    return loaded


def reference_of(event: object) -> object:
    """The identifier of the request, for the log and the answer of a failure."""
    context = event.get("requestContext") if isinstance(event, dict) else None
    return context.get("requestId") if isinstance(context, dict) else None


def record_path(event: object, *, hooks: bool = False) -> str:
    """With `hooks`, the route also serves the exceptions of the hooks."""
    path = event.get("pathParameters") if isinstance(event, dict) else None
    value = path.get("id") if isinstance(path, dict) else None
    if not isinstance(value, str) or not re.fullmatch(_HOOK_OR_RECORD_ID if hooks else _RECORD_ID, value):
        raise NotFoundError
    return value


def written_body(written: Written) -> Mapping[str, object]:
    body = exception_body(written.shown) | {"notice": "sent" if written.notice_sent else "not_sent"}
    return body | ({"warning": written.warning} if written.warning else {})


def reviewed_body(reviewed: Reviewed) -> Mapping[str, object]:
    return {
        "scope": values_of(reviewed.scope),
        "findings": [finding_row(each) for each in reviewed.findings[:PAGE_SIZE]],
        "total": len(reviewed.findings),
    }


def serve_write(
    event: object,
    *,
    route: str,
    client_id: str,
    origin: str,
    authorizer: Authorizer,
    produce: Callable[[Caller, Mapping[str, object]], tuple[int, Mapping[str, object]]],
    log: logging.Logger,
    about: Mapping[str, object],
) -> Response:
    """`produce` is the only path to a write and runs after every check of the request; `about` is added to the access
    record and `produce` may fill it, only with values that it has checked."""
    request = event if isinstance(event, dict) else {}
    reference = reference_of(request)
    fields: dict[str, object] = {"route": route, "reference": reference}
    level = logging.INFO
    body: Mapping[str, object]
    try:
        caller = caller_of(event, client_id)
        if caller is None:
            raise _Refused(401, "unauthorized")
        fields |= {"user": caller.subject, "signed_in": caller.signed_in}
        headers = request.get("headers")
        headers = headers if isinstance(headers, dict) else {}
        if caller.user_name is None or not authorizer.allows(caller.user_name) or headers.get("origin") != origin:
            raise _Refused(403, "forbidden")
        status, body = produce(caller, _body(request, headers))
        result = "ok"
    except _Refused as error:
        status, result, body = error.status, error.code, {"code": error.code}
    except InvalidRegistrationError as error:
        status, result = 422, "not_valid"
        body = {"code": result, "fields": error.fields}
    except DuplicateError as error:
        status, result = 409, "duplicate"
        last_day = error.record.last_day
        body = {"code": result, "id": error.record.id, "last_day": last_day.isoformat() if last_day else None}
        if error.state:
            body["state"] = error.state.value
    except ChangedError as error:
        status, result = 409, "changed"
        body = {"code": result, "exception": exception_body(error.present)}
    except CoveredError as error:
        status, result = 409, "covered"
        body = {"code": result, "id": error.id}
    except NotFoundError:
        status, result, body = 404, "not_found", {"code": "not_found"}
    except (IdentityUnavailableError, StoreUnavailableError, UnavailableError) as error:
        status, result, level = 503, "unavailable", logging.ERROR
        fields["reason"] = str(error) or type(error).__name__
        body = {"code": result, "reference": reference}
    except Exception as error:
        status, result, level = 500, "not_confirmed", logging.ERROR
        body = {"code": result, "reference": reference}
        if not isinstance(error, NotConfirmedError):
            # Only the type: the message of an unexpected error can quote the data.
            log.error("unhandled_error", extra={"error": type(error).__name__, "reference": reference})
    log.log(level, "access", extra=fields | dict(about) | {"result": result})
    return _response(status, body)
