"""The HTTP request and answer of the reception, and the composition of the function.

The answers are closed: a refused sender learns nothing, and a refused report only its closed reason.
"""

import base64
import binascii
import json
import logging
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from findings_tracker.adapters.report_store import S3ReportStore, create_client
from findings_tracker.application.receive import Outcome, Receipt, Receive, ReportStore, StoreUnavailableError
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, registry_of, required
from findings_tracker.domain.claims import ClaimError, numeric_id
from findings_tracker.domain.report import MAX_COMPRESSED_BYTES, TOOL_PARAMETER, FailureReason, ReportError

# Base64 writes 4 characters for each 3 bytes.
_MAX_ENCODED_LENGTH = (MAX_COMPRESSED_BYTES + 2) // 3 * 4

Response = dict[str, Any]
App = Callable[[object], Response]


def _response(code: int, **body: str) -> Response:
    return {"statusCode": code, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def _map(value: object, *names: str) -> Mapping[str, object]:
    """The object at `names` inside `value`, or an empty one."""
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _body(event: Mapping[str, object]) -> bytes:
    """The compressed bytes. API Gateway encodes a binary body; a text body cannot be a gzip."""
    body = event.get("body")
    if not isinstance(body, str) or event.get("isBase64Encoded") is not True:
        raise ReportError(FailureReason.BAD_GZIP)
    if len(body) > _MAX_ENCODED_LENGTH:
        raise ReportError(FailureReason.TOO_LARGE)
    try:
        return base64.b64decode(body, validate=True)
    except binascii.Error, ValueError:
        raise ReportError(FailureReason.BAD_GZIP) from None


def _answer(log: logging.Logger, receipt: Receipt) -> Response:
    sender = receipt.sender
    fields = {
        "repository_id": sender.repository.repository_id,
        "tool": sender.tool.value,
        "run": str(sender.order),
        "result": receipt.outcome.value,
        "reason": receipt.reason and receipt.reason.value,
        "path": receipt.path,
    }
    log.info("report", extra=fields)
    if receipt.reason:
        return _response(422, reason=receipt.reason.value)
    return _response(202 if receipt.outcome is Outcome.RECEIVED else 200, status=receipt.outcome.value)


def _app(log: logging.Logger, receive: Receive) -> App:
    def app(event: object) -> Response:
        request = _map(event)
        claims = _map(request, "requestContext", "authorizer", "jwt", "claims")
        fields: dict[str, object] = {"repository_id": numeric_id(claims.get("repository_id"))}
        try:
            tool_name = _map(request, "queryStringParameters").get(TOOL_PARAMETER)
            return _answer(log, receive(claims, tool_name, lambda: _body(request)))
        except ClaimError as error:
            log.warning("report", extra=fields | {"result": "forbidden", "reason": error.code.value})
            return _response(403, message="Forbidden")
        except StoreUnavailableError as error:
            log.error("report", extra=fields | {"result": "failed", "reason": error.code})
            return _response(503, message="Service unavailable")
        except Exception as error:
            # Only the type: the message of an unexpected error can quote the report.
            fields |= {"result": "failed", "reason": "unexpected", "error": type(error).__name__}
            log.error("report", extra=fields)
            return _response(500, message="Internal error")

    return app


def build(
    environ: Mapping[str, str], store: ReportStore | None = None, clock: Callable[[], datetime] | None = None
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging("ingest")
    try:
        bucket = required(environ, "REPORTS_BUCKET")
        registry = registry_of(environ)
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object) -> Response:
            return _response(503, message="Service unavailable")

        return closed
    store = store or S3ReportStore(create_client(), bucket)
    return _app(log, Receive(registry, store, clock or (lambda: datetime.now(UTC))))
