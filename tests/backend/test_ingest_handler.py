"""The HTTP answers of the reception function and what its log says."""

import base64
import gzip
import importlib
import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.report import MAX_COMPRESSED_BYTES
from services.ingest.app import App, build

ROOT = Path(__file__).parents[2]
NOW = datetime(2030, 1, 15, tzinfo=UTC)
REPOSITORY_ID = 1482442696  # the private repository of the list
ENVIRON = {"REPORTS_BUCKET": "sample-bucket", "REGISTRY_FILE": str(ROOT / "tests/data/repositories.json")}
SAMPLE = (ROOT / "samples/gitleaks/appeared.json").read_bytes()


class Store:
    def __init__(self, error: Exception | None = None) -> None:
        self.keys: list[str] = []
        self.error = error

    def create(self, key: str, body: bytes, metadata: Mapping[str, str]) -> bool:
        if self.error:
            raise self.error
        self.keys.append(key)
        return self.keys.count(key) == 1


def event(body: bytes = gzip.compress(SAMPLE), **claims: str) -> dict[str, Any]:
    token = {
        "repository_owner_id": "331796912",
        "repository_id": str(REPOSITORY_ID),
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "aud": "nubesegura-findings-tracker",
        "event_name": "push",
        "workflow_ref": "hidden-owner/hidden-name/.github/workflows/findings-report.yml@refs/heads/main",
        "sha": "b" * 40,
        "run_id": "900",
        "run_number": "5",
        "run_attempt": "1",
    }
    return {
        "requestContext": {"authorizer": {"jwt": {"claims": token | claims}}},
        "queryStringParameters": {"tool": "gitleaks"},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def app(store: Store | None = None, environ: Mapping[str, str] = ENVIRON) -> App:
    return build(environ, store or Store(), lambda: NOW)


def answer(response: dict[str, Any]) -> tuple[int, Any]:
    return response["statusCode"], json.loads(response["body"])


def lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_a_report_is_received_once(capsys: pytest.CaptureFixture[str]) -> None:
    store = Store()
    receive = app(store)

    assert answer(receive(event())) == (202, {"status": "received"})
    assert answer(receive(event())) == (200, {"status": "already_received"})

    first = lines(capsys)[0]
    del first["time"]
    assert first == {
        "level": "INFO",
        "event": "report",
        "repository_id": REPOSITORY_ID,
        "tool": "gitleaks",
        "run": "0001-0000000005-0001",
        "result": "received",
    }


def test_a_refused_sender_gets_a_generic_403_and_one_line_without_the_name(capsys: pytest.CaptureFixture[str]) -> None:
    store = Store()

    assert answer(app(store)(event(event_name="pull_request_target"))) == (403, {"message": "Forbidden"})

    assert store.keys == []
    (line,) = lines(capsys)
    assert (line["result"], line["reason"], line["repository_id"]) == ("forbidden", "bad_event", REPOSITORY_ID)
    assert "hidden-name" not in json.dumps(line)


@pytest.mark.parametrize("found", [None, [], {}, {"requestContext": None}, {"requestContext": {"authorizer": []}}])
def test_an_event_without_claims_is_forbidden(found: object) -> None:
    assert answer(app()(found))[0] == 403


@pytest.mark.parametrize(
    ("body", "encoded", "reason"),
    [
        ("plain text", False, "bad_gzip"),
        ("***", True, "bad_gzip"),
        (None, True, "bad_gzip"),
        ("A" * (MAX_COMPRESSED_BYTES * 2), True, "too_large"),
    ],
)
def test_a_body_that_cannot_be_decoded_is_422(body: str | None, encoded: bool, reason: str) -> None:
    found = event() | {"body": body, "isBase64Encoded": encoded}

    assert answer(app()(found)) == (422, {"reason": reason})


@pytest.mark.parametrize("field", ["rule_id", "file"])
def test_nothing_of_a_refused_value_reaches_the_log_or_the_answer(
    field: str, capsys: pytest.CaptureFixture[str]
) -> None:
    value = "ghp_" + secrets.token_hex(20)
    report = json.loads(SAMPLE)
    report["findings"][0][field] = value

    response = app()(event(gzip.compress(json.dumps(report).encode())))

    assert answer(response) == (422, {"reason": "unredacted_value"})
    out = capsys.readouterr().out
    assert value not in out + json.dumps(response)
    assert json.loads(out)["path"] == f"findings[].{field}"


@pytest.mark.parametrize(
    ("error", "status", "reason"),
    [(StoreUnavailableError(), 503, "store_unavailable"), (KeyError("planted"), 500, "unexpected")],
)
def test_a_failure_is_logged_without_its_text(
    error: Exception, status: int, reason: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert app(Store(error))(event())["statusCode"] == status

    out = capsys.readouterr().out
    assert json.loads(out)["reason"] == reason
    assert "planted" not in out


@pytest.mark.parametrize("missing", ["REPORTS_BUCKET", "REGISTRY_FILE"])
def test_a_wrong_configuration_answers_503(missing: str, capsys: pytest.CaptureFixture[str]) -> None:
    environ = {name: value for name, value in ENVIRON.items() if name != missing}

    assert app(environ=environ)(event())["statusCode"] == 503
    assert missing in capsys.readouterr().out


def test_the_handler_is_wired_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in (ENVIRON | {"AWS_DEFAULT_REGION": "us-east-2"}).items():
        monkeypatch.setenv(name, value)

    handler = importlib.import_module("services.ingest.handler")

    assert handler.lambda_handler({}, None)["statusCode"] == 403
