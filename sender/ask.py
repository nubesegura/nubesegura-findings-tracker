"""Asks the portal for the exceptions of this repository (design 3.2 and 6). It never fails: without an answer, the
result says why, and the comparison goes on with nothing covered."""

import json
import random
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from http.client import HTTPException

from findings_tracker.domain.report import TOOL_PARAMETER, Tool
from sender import send
from sender.compare import Answer, Word, read_answer

AUDIENCE = "nubesegura-findings-tracker-exceptions"
# Seconds from the first attempt; each one also waits a random part of `JITTER_SECONDS`.
ATTEMPT_OFFSETS = (0, 3, 10, 30, 60)
JITTER_SECONDS = 3.0
REQUEST_SECONDS = 10.0
TOTAL_SECONDS = 90.0
MAX_ANSWER_BYTES = 1024 * 1024


def _address(environ: Mapping[str, str], tool: Tool) -> str:
    """The address of the reception with the path changed."""
    url = environ[send.URL_VARIABLE]
    if send.https_parts(url).query or not url.endswith("/reports"):
        raise ValueError("not the address of the reception")
    return f"{url.removesuffix('reports')}exceptions?{TOOL_PARAMETER}={tool.value}"


def ask(
    tool: Tool,
    repository_id: int,
    runtime: send.Runtime,
    *,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    jitter: Callable[[], float] = lambda: random.SystemRandom().uniform(0, JITTER_SECONDS),
) -> Answer:
    # A pull request of a fork gets no token.
    if not all(runtime.environ.get(name) for name in (send.TOKEN_URL_VARIABLE, send.TOKEN_REQUEST_VARIABLE)):
        return Answer(Word.NO_TOKEN)
    try:
        url = _address(runtime.environ, tool)
    except KeyError, ValueError:
        return Answer(Word.NO_ANSWER)
    start = runtime.clock()
    end = start + TOTAL_SECONDS

    def bounded(method: str, address: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        left = end - runtime.clock()
        if left <= 0:
            raise TimeoutError
        seconds = min(REQUEST_SECONDS, left)
        return runtime.transport(method, address, headers, body, seconds=seconds, limit=MAX_ANSWER_BYTES)

    limited = replace(runtime, transport=bounded)
    for offset in ATTEMPT_OFFSETS:
        runtime.sleep(max(0.0, start + offset + jitter() - runtime.clock()))
        if runtime.clock() >= end:
            break
        try:
            status, token = send.request_token(AUDIENCE, limited)
            if not token:
                continue
            status, body = bounded("GET", url, {"Authorization": f"Bearer {token}"}, None)
        # An answer of the token service that cannot be read is like no answer.
        except OSError, HTTPException, json.JSONDecodeError, UnicodeDecodeError:
            continue
        except KeyError, TypeError, ValueError:
            return Answer(Word.NO_TOKEN)
        if status == 200:
            return read_answer(body, tool, repository_id, now())
        if status in (400, 401, 403):
            return Answer(Word.REFUSED)
        if not send.repeatable(status):
            break
    return Answer(Word.NO_ANSWER)
