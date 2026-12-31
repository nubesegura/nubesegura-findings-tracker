"""Sends one report to the reception: `python -I send.py <tool> <report.json>`.

It never makes a workflow fail: every problem ends in one warning line without detail and exit code 0. The contract
is `findings_tracker.domain.report`, taken from the same checkout: there is no second copy.
"""

import gzip
import json
import os
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "backend"))
try:
    from findings_tracker.domain.report import (
        AUDIENCE,
        MAX_COMPRESSED_BYTES,
        TOOL_PARAMETER,
        FailureReason,
        ReportError,
        Tool,
        failed_mark,
        parse_report,
    )
except Exception:
    if __name__ != "__main__":
        raise
    # For example, a Python too old to read the contract.
    print("::warning::The findings report was not sent.")
    raise SystemExit(0) from None

URL_VARIABLE = "FINDINGS_INGEST_URL"
TOKEN_URL_VARIABLE = "ACTIONS_ID_TOKEN_REQUEST_URL"  # noqa: S105 - the name of a variable
TOKEN_REQUEST_VARIABLE = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"  # noqa: S105 - the name of a variable
# Seconds from the first attempt.
ATTEMPT_OFFSETS = (0, 60, 240)
REQUEST_SECONDS = 30.0
MAX_ANSWER_BYTES = 64 * 1024

# Method, address, headers and body; the question of `ask` also gives `seconds` and `limit`.
type Transport = Callable[..., tuple[int, bytes]]


def https_parts(url: str) -> SplitResult:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.fragment:
        raise ValueError("not an https address")
    return parts


def https_request(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    *,
    seconds: float = REQUEST_SECONDS,
    limit: int = MAX_ANSWER_BYTES,
    connect: Callable[..., HTTPConnection] = HTTPSConnection,
) -> tuple[int, bytes]:
    """One request with a limit for the whole of it. A redirect is an answer like any other: it is never followed."""
    parts = https_parts(url)
    target = f"{parts.path or '/'}?{parts.query}" if parts.query else parts.path or "/"
    answers: list[tuple[int, bytes]] = []
    errors: list[Exception] = []

    def exchange() -> None:
        try:
            connection = connect(parts.hostname, parts.port, timeout=seconds)
            try:
                connection.request(method, target, body=body, headers=dict(headers))
                response = connection.getresponse()
                answers.append((response.status, response.read(limit)))
            finally:
                connection.close()
        except Exception as error:  # Raised again below: a thread would print it, with the token in some of them.
            errors.append(error)

    # The timeout of a socket starts again with each byte; the join is the limit of the whole request.
    thread = threading.Thread(target=exchange, daemon=True)
    thread.start()
    thread.join(seconds)
    if errors:
        raise errors[0]
    if not answers:
        raise TimeoutError
    return answers[0]


@dataclass(frozen=True)
class Runtime:
    """What the client takes from outside, so that a test can replace it."""

    environ: Mapping[str, str]
    transport: Transport = https_request
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


def repeatable(status: int | None) -> bool:
    """`None` is a network error."""
    return status is None or status == 429 or status >= 500


def request_token(audience: str, runtime: Runtime) -> tuple[int, str]:
    url = runtime.environ[TOKEN_URL_VARIABLE]
    url += ("&" if "?" in url else "?") + f"audience={audience}"
    headers = {"Authorization": f"Bearer {runtime.environ[TOKEN_REQUEST_VARIABLE]}"}
    status, answer = runtime.transport("GET", url, headers, None)
    if status != 200:
        if repeatable(status):
            return status, ""
        raise ValueError("no token")
    token = json.loads(answer)["value"]
    if not isinstance(token, str) or not token:
        raise ValueError("no token")
    return status, token


def deliver(url: str, body: bytes, runtime: Runtime) -> tuple[int | None, list[int | None]]:
    """The last status, and the answers to the earlier times that the report was posted (`None`: no answer).

    A new token is requested right before each attempt, because it lives for a few minutes only.
    """
    start = runtime.clock()
    status: int | None = None
    posts: list[int | None] = []
    for offset in ATTEMPT_OFFSETS:
        runtime.sleep(max(0.0, start + offset - runtime.clock()))
        try:
            # A gzip file, not an encoded JSON: the reception only takes a body that reaches it as binary.
            headers = {"Content-Type": "application/gzip"}
            status, token = request_token(AUDIENCE, runtime)
            if not token:
                continue
            headers["Authorization"] = f"Bearer {token}"
            posts.append(None)
            status = posts[-1] = runtime.transport("POST", url, headers, body)[0]
        except OSError, HTTPException:
            status = None
        if not repeatable(status):
            break
    return status, posts[:-1]


def compressed_body(data: bytes, tool: Tool) -> tuple[bytes, FailureReason | None]:
    """The report in gzip; or a failed mark and its reason, when it is too large or does not follow the contract.

    Checking the contract here keeps a field that is not in it inside the repository.
    """
    try:
        parse_report(data, tool)
    except ReportError as error:
        reason = FailureReason.TOO_LARGE if error.reason == FailureReason.TOO_LARGE else FailureReason.TOOL_ERROR
    else:
        body = gzip.compress(data, mtime=0)
        if len(body) <= MAX_COMPRESSED_BYTES:
            return body, None
        reason = FailureReason.TOO_LARGE
    return gzip.compress(failed_mark(tool, reason), mtime=0), reason


def endpoint(environ: Mapping[str, str], tool: Tool) -> str:
    url = environ[URL_VARIABLE]
    if https_parts(url).query:
        raise ValueError("the address has a query")
    return f"{url}?{TOOL_PARAMETER}={tool.value}"


def send_report(data: bytes, tool: Tool, runtime: Runtime) -> None:
    """One line: a warning unless the report arrived as it was."""
    body, reason = compressed_body(data, tool)
    status, earlier = deliver(endpoint(runtime.environ, tool), body, runtime)
    # A 429 refused the request. After any other failed post, what is stored can be this report.
    if status == 202 or (status == 200 and 503 not in earlier and any(answer != 429 for answer in earlier)):
        if reason:
            print(f"::warning::The {tool} report was not accepted ({reason}); the scan was recorded as failed.")
        else:
            print(f"The {tool} report was received.")
    elif status == 200 and 503 in earlier:
        print(f"::warning::The {tool} report of this run had already been received; it may not be this one.")
    elif status == 200:
        # Design 2.3: somebody else may have sent a report for this run first.
        print(f"::warning::The {tool} report of this run had already been received before it was sent.")
    else:
        print(f"::warning::The {tool} report was not sent.")


def main(argv: list[str], runtime: Runtime) -> int:
    try:
        name, path = argv
        send_report(Path(path).read_bytes(), Tool(name), runtime)
    except Exception:
        # No detail: the text of an exception can carry the token or a part of the report.
        print("::warning::The findings report was not sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], Runtime(os.environ)))
