"""The question to the portal (design 3.2 and 6): limits, what is tried again, and what leaves the job."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest
from sender import ask, compare, send

from findings_tracker.domain.report import Tool

NOW = datetime(2030, 1, 21, 12, tzinfo=UTC)
ENVIRON = {
    send.URL_VARIABLE: "https://reception.example/v1/reports",
    send.TOKEN_URL_VARIABLE: "https://token.example/id?v=2",
    send.TOKEN_REQUEST_VARIABLE: "fake-request",
}
ENTRY = {"result": "accepted", "until": "2030-02-01", "match": {"package": "a", "identifiers": ["X-1"]}}
ANSWER = {"version": 1, "generated_at": NOW.isoformat(), "repository_id": 7, "tool": "pip-audit", "entries": [ENTRY]}


class Portal:
    """A clock that moves with the sleeps and with the requests."""

    def __init__(self, *statuses: int | None, body: object = ANSWER, seconds: float = 0) -> None:
        self.statuses, self.body, self.seconds = list(statuses), json.dumps(body).encode(), seconds
        self.now = 0.0
        self.asked: list[tuple[float, str]] = []
        self.tokens: list[str] = []
        self.limits: list[float] = []

    def transport(
        self, method: str, url: str, headers: Mapping[str, str], body: bytes | None, *, seconds: float, limit: int
    ) -> tuple[int, bytes]:
        self.limits.append(seconds)
        self.now += min(self.seconds, seconds)
        if url.startswith("https://token."):
            self.tokens.append(url)
            return 200, b'{"value": "fake-token"}'
        self.asked.append((self.now, url))
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if status is None:
            raise OSError
        return status, self.body

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def ask(self, **environ: str) -> compare.Answer:
        runtime = send.Runtime(ENVIRON | environ, self.transport, lambda: self.now, self.sleep)
        return ask.ask(Tool.PIP_AUDIT, 7, runtime, now=lambda: NOW, jitter=lambda: 3.0)


def test_it_asks_again_with_a_new_token_and_within_its_time() -> None:
    portal = Portal(None, 429, 503, 200)
    found = portal.ask()
    assert (found.word, len(found.entries)) == ("used", 1)
    assert [at for at, _ in portal.asked] == [3, 6, 13, 33]
    assert portal.asked[0][1] == "https://reception.example/v1/exceptions?tool=pip-audit"
    assert len(portal.tokens) == 4
    assert all(url.endswith("&audience=nubesegura-findings-tracker-exceptions") for url in portal.tokens)


def test_a_token_service_that_answers_no_json_is_asked_again() -> None:
    portal = Portal(200)
    answers = iter([b"<html>", b"\xff"])
    real = portal.transport

    def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None, **limits: Any) -> Any:
        status, content = real(method, url, headers, body, **limits)
        return status, next(answers, content) if url.startswith("https://token.") else content

    portal.transport = transport  # type: ignore[method-assign]
    assert portal.ask().word == "used" and len(portal.tokens) == 3


@pytest.mark.parametrize("seconds", [0, 100])
def test_without_an_answer_it_stops_within_90_seconds(seconds: float) -> None:
    portal = Portal(500, seconds=seconds)
    assert portal.ask().word == "no_answer"
    assert portal.now <= 90 and max(portal.limits) <= 10 and len(portal.asked) <= 5


@pytest.mark.parametrize(("status", "word"), [(400, "refused"), (401, "refused"), (403, "refused"), (302, "no_answer")])
def test_a_refusal_is_not_repeated(status: int, word: str) -> None:
    portal = Portal(status)
    assert (portal.ask().word, len(portal.asked)) == (word, 1)


def test_without_a_token_or_an_address_nothing_is_asked() -> None:
    portal = Portal(200)
    assert portal.ask(**{send.TOKEN_REQUEST_VARIABLE: ""}).word == "no_token"
    assert portal.ask(**{send.URL_VARIABLE: ""}).word == "no_answer"
    assert portal.asked == []


def test_only_what_the_comparison_reads_is_handed_on() -> None:
    body = ANSWER | {"reason": "private", "entries": [ENTRY | {"by": "person"}, ENTRY | {"match": {"reason": "no"}}]}
    handed = Portal(200, body=body).ask().handed()
    assert json.loads(handed) == ANSWER | {"entries": [ENTRY, {}]}
    assert Portal(200, body=ANSWER | {"repository_id": 8}).ask().handed() == '{"exceptions":"no_answer"}'
    assert compare.read_answer(handed.encode(), Tool.PIP_AUDIT, 7, NOW).entries
