"""The HTTP request and answer of the question of a pipeline, and the composition of the function.

The answer holds what the comparison of a scan needs and nothing else: no reason and no author.
"""

import json
import logging
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from findings_tracker.adapters import exceptions_table, state_reader
from findings_tracker.application.answer_pipeline import Answer, AnswerPipeline, BadQuestionError, Exceptions
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, registry_of, required
from findings_tracker.domain.claims import ClaimError, numeric_id
from findings_tracker.domain.coverage import values_of

# Of the answer: a change of what `match` or `result` mean is another version.
VERSION = 1

Response = dict[str, Any]
App = Callable[[object], Response]


def _response(status: int, body: Mapping[str, object]) -> Response:
    headers = {"content-type": "application/json", "cache-control": "no-store"}
    return {"statusCode": status, "headers": headers, "body": json.dumps(body, separators=(",", ":"))}


def _map(value: object, *names: str) -> Mapping[str, object]:
    """The object at `names` inside `value`, or an empty one."""
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _body(answer: Answer) -> Mapping[str, object]:
    return {
        "version": VERSION,
        "generated_at": answer.at.isoformat(timespec="seconds"),
        "repository_id": answer.asker.repository_id,
        "tool": answer.tool.value,
        "entries": [
            {
                "result": record.type.result.value,
                "until": record.last_day.isoformat() if record.last_day else None,
                "match": values_of(record.scope),
            }
            for record in answer.entries
        ],
    }


def _app(log: logging.Logger, ask: AnswerPipeline) -> App:
    def app(event: object) -> Response:
        claims = _map(event, "requestContext", "authorizer", "jwt", "claims")
        fields: dict[str, object] = {"repository_id": numeric_id(claims.get("repository_id"))}
        try:
            answer = ask(claims, _map(event, "queryStringParameters"))
            body = _body(answer)
            fields |= {"tool": answer.tool.value, "trigger": answer.asker.event, "count": len(answer.entries)}
            log.info("question", extra=fields | {"result": "answered"})
            return _response(200, body)
        except ClaimError as error:
            log.warning("question", extra=fields | {"result": "forbidden", "reason": error.code.value})
            return _response(403, {"message": "Forbidden"})
        except BadQuestionError:
            log.warning("question", extra=fields | {"result": "bad_request"})
            return _response(400, {"message": "Bad request"})
        except StoreUnavailableError as error:
            log.error("question", extra=fields | {"result": "failed", "reason": error.code})
            return _response(503, {"message": "Service unavailable"})
        except Exception as error:
            # Only the type: the message of an unexpected error can quote an exception.
            fields |= {"result": "failed", "reason": "unexpected", "error": type(error).__name__}
            log.error("question", extra=fields)
            return _response(500, {"message": "Internal error"})

    return app


def build(
    environ: Mapping[str, str], exceptions: Exceptions | None = None, clock: Callable[[], datetime] | None = None
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging("pipeline")
    try:
        table = required(environ, "EXCEPTIONS_TABLE")
        registry = registry_of(environ)
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object) -> Response:
            return _response(503, {"message": "Service unavailable"})

        return closed
    exceptions = exceptions or exceptions_table.ExceptionsTable(state_reader.create_client(), table)
    return _app(log, AnswerPipeline(registry, exceptions, clock or (lambda: datetime.now(UTC))))
