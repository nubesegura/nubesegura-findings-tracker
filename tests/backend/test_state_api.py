"""The access table of the portal and its `state` route."""

import importlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.adapters.http_api import App
from findings_tracker.application.authorize import (
    DirectoryUser,
    IdentityUnavailableError,
)
from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import Listed
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.exception_record import ExceptionRecord
from findings_tracker.domain.history import Outcome, ScanRecord
from findings_tracker.domain.registry import load_registry
from findings_tracker.domain.report import FailureReason, ScanOrder
from services.state.app import build

ROOT = Path(__file__).parents[2]
SECOPS, CLIENT = "group-secops", "client-portal"
ENVIRON = {
    "IDENTITY_STORE_ID": "d-sample",
    "SECOPS_GROUP_ID": SECOPS,
    "CLIENT_ID": CLIENT,
    "HISTORY_TABLE": "sample-history",
    "EXCEPTIONS_TABLE": "sample-exceptions",
    "REGISTRY_FILE": str(ROOT / "tests/data/repositories.json"),
    "PRIVATE_REPOSITORY_NAMES": "{}",
}
CLAIMS = {
    "sub": "opaque-user",
    "token_use": "id",
    "aud": CLIENT,
    "cognito:username": "IdentityCenter_sample",
    "auth_time": "1893456000",
}
FORBIDDEN = '{"code":"forbidden"}'


class Directory:
    def __init__(self, user: DirectoryUser | None = None, fails: bool = False) -> None:
        self.user, self.fails, self.lookups = user, fails, 0

    def find_user(self, user_name: str, group_id: str) -> DirectoryUser | None:
        self.lookups += 1
        if self.fails:
            raise IdentityUnavailableError("ThrottlingException")
        return self.user


@dataclass
class Records:
    error: Exception | None = None

    def records(self) -> Mapping[Stream, StreamRecord]:
        if self.error:
            raise self.error
        return {}

    def active(self) -> Sequence[Listed]:
        return []


class NoExceptions:
    def all(self) -> Sequence[ExceptionRecord]:
        return []


def member(**changes: Any) -> DirectoryUser:
    return replace(DirectoryUser("sample", True, True), **changes)


def request(claims: Mapping[str, str] | None = CLAIMS) -> dict[str, Any]:
    authorizer = {} if claims is None else {"jwt": {"claims": claims}}
    return {"requestContext": {"requestId": "request-1", "authorizer": authorizer}}


def app(directory: Directory, records: Records | None = None) -> App:
    return build(ENVIRON, directory, records or Records(), lambda: datetime(2030, 1, 1, tzinfo=UTC), NoExceptions())


def logged(capsys: pytest.CaptureFixture[str]) -> Sequence[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_a_secops_member_reads_the_state(capsys: pytest.CaptureFixture[str]) -> None:
    response = app(Directory(member()))(request())

    assert response["statusCode"] == 200
    assert response["headers"]["cache-control"] == "no-store"
    repositories = json.loads(response["body"])["repositories"]
    assert {each["state"] for each in repositories} == {"not_scanned"}
    assert repositories[0]["open_by_severity"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "no_severity": 0,
    }
    assert repositories[0]["tools"][0] == {
        "tool": "checkov",
        "state": "not_scanned",
        "last_scan_at": None,
        "last_success_at": None,
        "old_by_days": None,
        "reason": None,
        "old_since": None,
    }
    [line] = logged(capsys)
    assert (line["route"], line["result"], line["user"]) == ("state", "ok", "opaque-user")
    assert line["signed_in"] == "2030-01-01T00:00:00+00:00"
    assert "sample" not in json.dumps(line)


def test_only_a_failed_scan_of_the_images_says_why() -> None:
    at = datetime(2030, 1, 1, tzinfo=UTC)
    scan = ScanRecord(ScanOrder(1, 1, 1), at, "a" * 40, None, Outcome.FAILED, FailureReason.TIMEOUT)

    class Failed(Records):
        def records(self) -> Mapping[Stream, StreamRecord]:
            listed = load_registry(Path(ENVIRON["REGISTRY_FILE"]).read_bytes()).repositories
            record = StreamRecord(last_scan=scan)
            return {Stream(each.stream_key, tool): record for each in listed for tool in each.workflows}

    body = json.loads(app(Directory(member()), Failed())(request())["body"])

    tools = [tool for each in body["repositories"] for tool in each["tools"]]
    assert {(tool["state"], tool["reason"]) for tool in tools} == {("failed", None)}


@pytest.mark.parametrize(
    ("user", "claims"),
    [
        (None, CLAIMS),
        (member(member=False), CLAIMS),
        (member(enabled=False), CLAIMS),
        (member(user_name="Sample"), CLAIMS),
        (member(), CLAIMS | {"cognito:username": "sample"}),
        (member(), CLAIMS | {"cognito:username": "Other_sample"}),
        (member(), CLAIMS | {"cognito:username": "IdentityCenter_"}),
        (member(), {name: value for name, value in CLAIMS.items() if name != "cognito:username"}),
    ],
    ids=["unknown", "other-group", "disabled", "other-case", "local", "other-provider", "no-name", "no-claim"],
)
def test_every_refusal_of_a_user_is_the_same_403(user: DirectoryUser | None, claims: dict[str, str]) -> None:
    response = app(Directory(user), Records(AssertionError("read before the decision")))(request(claims))

    assert (response["statusCode"], response["body"]) == (403, FORBIDDEN)


@pytest.mark.parametrize(
    "claims",
    [
        None,
        CLAIMS | {"token_use": "access"},
        CLAIMS | {"aud": "another-client"},
        {name: value for name, value in CLAIMS.items() if name != "aud"},
        CLAIMS | {"sub": ""},
        {"repository_id": "1", "aud": CLIENT},
    ],
    ids=["none", "access-token", "other-audience", "no-audience", "no-subject", "workflow-token"],
)
def test_a_token_that_is_not_an_id_token_of_the_portal_gets_401(claims: dict[str, str] | None) -> None:
    directory = Directory(member())

    response = app(directory)(request(claims))

    assert (response["statusCode"], response["body"], directory.lookups) == (401, '{"code":"unauthorized"}', 0)


@pytest.mark.parametrize(
    ("directory", "records", "status"),
    [
        (Directory(fails=True), Records(), 503),
        (Directory(member()), Records(StoreUnavailableError()), 503),
        (Directory(member()), Records(ValueError("a-private-name")), 500),
    ],
)
def test_a_failure_gives_no_data(
    directory: Directory, records: Records, status: int, capsys: pytest.CaptureFixture[str]
) -> None:
    response = app(directory, records)(request())

    assert response["statusCode"] == status
    body = json.loads(response["body"])
    assert (sorted(body), body["reference"]) == (["code", "reference"], "request-1")
    assert "a-private-name" not in capsys.readouterr().out


def test_a_user_removed_from_the_group_is_refused_on_the_next_call() -> None:
    directory = Directory(member())
    portal = app(directory)
    assert portal(request())["statusCode"] == 200

    directory.user = member(member=False)

    assert (portal(request())["statusCode"], directory.lookups) == (403, 2)


def test_a_wrong_configuration_answers_503_and_nothing_else(capsys: pytest.CaptureFixture[str]) -> None:
    response = build(ENVIRON | {"CLIENT_ID": ""})(request())

    assert (response["statusCode"], json.loads(response["body"])["code"]) == (503, "unavailable")
    assert logged(capsys)[0]["variable"] == "CLIENT_ID"


@pytest.mark.parametrize("wrong", ["", "not json", "[]", '{"one": "name"}', '{"7": ["sample-hidden-name"]}'])
def test_wrong_private_names_close_the_function_without_showing_them(
    wrong: str, capsys: pytest.CaptureFixture[str]
) -> None:
    response = build(ENVIRON | {"PRIVATE_REPOSITORY_NAMES": wrong})(request())

    out = capsys.readouterr().out
    assert response["statusCode"] == 503
    assert "PRIVATE_REPOSITORY_NAMES" in out and "sample-hidden-name" not in out


def test_the_handler_is_wired_at_cold_start(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in (ENVIRON | {"AWS_DEFAULT_REGION": "us-east-2"}).items():
        monkeypatch.setenv(name, value)

    handler = importlib.import_module("services.state.handler")

    assert handler.lambda_handler(request(None), None)["statusCode"] == 401
