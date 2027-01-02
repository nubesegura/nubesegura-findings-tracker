"""The question of a pipeline for its exceptions (design 3.2): who may ask, and what the answer holds."""

import json
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from findings_tracker.adapters.exceptions_table import item_of
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.claims import ClaimCode, ClaimError, authorize
from findings_tracker.domain.coverage import CheckovMark, CheckovScope, GitleaksMark, PipAuditMark, SoftwareScope
from findings_tracker.domain.exception_record import ExceptionRecord, RecordType
from findings_tracker.domain.registry import load_registry
from services.pipeline.app import App, build

NOW = datetime(2030, 1, 21, 12, 0, 0, 5, tzinfo=UTC)
TABLE = "sample-exceptions"
OWN, OTHER = 11, 22
REASON, AUTHOR = "Sample reason.", "sample.user"
ALL_EVENTS = ["push", "schedule", "workflow_dispatch", "pull_request"]


def record(number: int, type_: RecordType, scope: Any, repository: int = OWN, **more: Any) -> ExceptionRecord:
    key = f"{repository}#{type_.value}#{number:032x}#0001"
    return ExceptionRecord(
        f"{number:032x}", key, repository, type_, scope, REASON, datetime(2030, 1, 1, tzinfo=UTC), AUTHOR, **more
    )


SOFTWARE = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
RECORDS = [
    record(1, RecordType.SOFTWARE, SOFTWARE, last_day=date(2030, 1, 21)),
    record(2, RecordType.SOFTWARE, SoftwareScope("oldlib", SOFTWARE.identifiers), last_day=date(2030, 1, 20)),
    record(3, RecordType.SOFTWARE, SOFTWARE, last_day=date(2030, 2, 1), ended_at=NOW, ended_by=AUTHOR),
    record(4, RecordType.FALSE_POSITIVE, PipAuditMark("requirements.txt", "otherlib", SOFTWARE.identifiers)),
    record(5, RecordType.CHECKOV, CheckovScope("SC-AWS-S3-001", "*", None), last_day=date(2030, 2, 1)),
    record(6, RecordType.FALSE_POSITIVE, CheckovMark("SC-AWS-S3-002", "t.yaml", "AWS::S3::Bucket.Data", 1)),
    record(7, RecordType.REVOKED, GitleaksMark("generic-api-key", "src/sample.txt", "a" * 40, 12, 2)),
    record(8, RecordType.SOFTWARE, SOFTWARE, repository=OTHER, last_day=date(2030, 2, 1)),
]


class Store:
    """A store that gives every item, whatever was asked."""

    def __init__(self, records: Sequence[ExceptionRecord] = RECORDS, error: Exception | None = None) -> None:
        self.records, self.error, self.asked = records, error, list[int]()

    def of_repository(self, repository_id: int) -> Sequence[ExceptionRecord]:
        self.asked.append(repository_id)
        if self.error:
            raise self.error
        return self.records


def environ(tmp_path: Path) -> dict[str, str]:
    entry = {
        "visibility": "private",
        "branch": "main",
        "epoch": 1,
        "workflows": {"gitleaks": ".github/workflows/a.yml"},
    }
    test = entry | {"repository_id": 33, "test": True, "test_until": "2030-01-20"}
    path = tmp_path / "repositories.json"
    repositories = [entry | {"repository_id": OWN}, test]
    path.write_text(json.dumps({"repository_owner_id": 7, "repositories": repositories}))
    return {"EXCEPTIONS_TABLE": TABLE, "REGISTRY_FILE": str(path)}


def event(query: dict[str, str] | None = None, /, **changes: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "aud": "nubesegura-findings-tracker-exceptions",
        "repository_owner_id": "7",
        "repository_id": str(OWN),
        "event_name": "push",
    }
    claims = {name: value for name, value in (claims | changes).items() if value is not None}
    return {
        "queryStringParameters": {"tool": "pip-audit"} if query is None else query,
        "requestContext": {"authorizer": {"jwt": {"claims": claims}}, "requestId": "sample-request"},
    }


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def app(tmp_path: Path, store: Store) -> App:
    return build(environ(tmp_path), store, lambda: NOW)


@pytest.mark.parametrize("event_name", ALL_EVENTS)
def test_each_allowed_event_is_answered_from_any_ref_and_workflow(app: App, store: Store, event_name: str) -> None:
    answer = app(event(event_name=event_name, ref="refs/pull/1/merge", workflow_ref="other"))

    assert (answer["statusCode"], store.asked) == (200, [OWN])


def test_the_answer_has_only_what_the_comparison_needs_of_its_own_entries_in_force(app: App) -> None:
    answer = app(event())

    identifiers = ["SAMPLE-2030-0001"]
    assert answer["headers"]["cache-control"] == "no-store"
    assert json.loads(answer["body"]) == {
        "version": 1,
        "generated_at": "2030-01-21T12:00:00+00:00",
        "repository_id": OWN,
        "tool": "pip-audit",
        "entries": [
            {
                "result": "accepted",
                "until": "2030-01-21",
                "match": {"package": "samplelib", "identifiers": identifiers},
            },
            {
                "result": "false_positive",
                "until": None,
                "match": {"file": "requirements.txt", "package": "otherlib", "identifiers": identifiers},
            },
        ],
    }
    assert REASON not in answer["body"] and AUTHOR not in answer["body"]


@pytest.mark.parametrize(
    ("tool", "matches"),
    [
        ("checkov", [{"rule", "branch", "resource"}, {"rule", "file", "resource", "count"}]),
        ("gitleaks", [{"rule", "file", "commit", "line", "count"}]),
    ],
)
def test_each_tool_gets_its_entries(app: App, tool: str, matches: list[set[str]]) -> None:
    entries = json.loads(app(event({"tool": tool}))["body"])["entries"]

    assert [set(each["match"]) for each in entries] == matches


@pytest.mark.parametrize(
    "changes",
    [
        {"aud": None},
        {"aud": "nubesegura-findings-tracker"},
        {"aud": ["nubesegura-findings-tracker-exceptions"]},
        {"repository_owner_id": None},
        {"repository_owner_id": "8"},
        {"repository_id": None},
        {"repository_id": str(OTHER)},
        {"repository_id": OWN},
        {"repository_id": "33"},
        *({"event_name": name} for name in [None, "pull_request_target", "workflow_run", "issue_comment", "dynamic"]),
    ],
)
def test_every_other_token_is_refused_without_data(
    app: App, store: Store, changes: dict[str, object], capsys: pytest.CaptureFixture[str]
) -> None:
    answer = app(event(**changes))

    assert (answer["statusCode"], json.loads(answer["body"]), store.asked) == (403, {"message": "Forbidden"}, [])
    # A closed set of fields: no claim but the numeric ID of the repository.
    assert set(json.loads(capsys.readouterr().out)) <= {"time", "level", "event", "repository_id", "result", "reason"}


@pytest.mark.parametrize(
    "query",
    [
        {},
        {"tool": "other"},
        {"tool": "ecr"},
        {"tool": "pip-audit,checkov"},
        {"tool": "pip-audit", "repository_id": str(OTHER)},
    ],
)
def test_a_wrong_or_unknown_parameter_is_a_bad_request(app: App, store: Store, query: dict[str, str]) -> None:
    assert (app(event(query))["statusCode"], store.asked) == (400, [])


@pytest.mark.parametrize(("error", "status"), [(StoreUnavailableError(), 503), (ValueError(f"{REASON} {AUTHOR}"), 500)])
def test_a_failure_gives_no_data_and_logs_no_text_of_it(
    tmp_path: Path, error: Exception, status: int, capsys: pytest.CaptureFixture[str]
) -> None:
    answer = build(environ(tmp_path), Store(error=error), lambda: NOW)(event())

    logged = capsys.readouterr().out
    assert answer["statusCode"] == status
    assert "entries" not in answer["body"] and REASON not in answer["body"] + logged


def test_the_log_has_the_count_and_nothing_of_the_entries(app: App, capsys: pytest.CaptureFixture[str]) -> None:
    app(event())

    logged = capsys.readouterr().out
    line = json.loads(logged)
    assert (line["repository_id"], line["tool"], line["trigger"], line["count"]) == (OWN, "pip-audit", "push", 2)
    assert all(text not in logged for text in (REASON, AUTHOR, "samplelib", "SAMPLE-"))


def test_a_wrong_configuration_answers_only_503() -> None:
    assert build({})(event())["statusCode"] == 503


def test_the_table_is_read_only_with_queries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    with mock_aws():
        client = boto3.client("dynamodb")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("PK", "SK")],
            KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
        )
        for each in RECORDS:
            client.put_item(TableName=TABLE, Item=item_of(each))
        called: list[str] = []
        boto3.setup_default_session()
        assert boto3.DEFAULT_SESSION
        boto3.DEFAULT_SESSION.events.register("before-call.dynamodb", lambda model, **_: called.append(model.name))

        answer = build(environ(tmp_path), clock=lambda: NOW)(event())

    assert len(json.loads(answer["body"])["entries"]) == 2
    assert called == ["Query"]


def test_the_token_that_asks_cannot_send(tmp_path: Path) -> None:
    registry = load_registry(Path(environ(tmp_path)["REGISTRY_FILE"]).read_bytes())
    asking = event()["requestContext"]["authorizer"]["jwt"]["claims"]  # type: ignore[index]

    with pytest.raises(ClaimError) as caught:
        authorize(asking, "gitleaks", registry, NOW.date())

    assert caught.value.code is ClaimCode.BAD_AUDIENCE
