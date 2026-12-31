"""The routes of stage 3, `findings` and `report`, over the table and the bucket of moto."""

import base64
import gzip
import importlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest
from moto import mock_aws
from tests.backend.test_state_api import CLAIMS, ENVIRON, Directory, NoExceptions, logged, member

from findings_tracker.adapters.findings_reader import FindingsReader
from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.application.migrate import Move, StoredFinding
from findings_tracker.application.process import Pending, Stream, StreamRecord
from findings_tracker.domain.history import Event, EventType, Finding, Outcome, ScanRecord, Status, StreamState
from findings_tracker.domain.identity import Attributes, CheckovIdentity, FindingKey, PipAuditIdentity, key_of
from findings_tracker.domain.report import MAX_COMPRESSED_BYTES, FailureReason, ScanOrder, Severity, Tool
from services.findings.app import build as build_findings
from services.report.app import build as build_report

NOW = datetime(2030, 3, 1, 12, tzinfo=UTC)
TABLE, BUCKET = "sample-history", "sample-bucket"
SETTINGS = ENVIRON | {"REPORTS_BUCKET": BUCKET, "PRIVATE_REPOSITORY_NAMES": '{"1482442696": "hidden"}'}
PUBLIC, PRIVATE = "1506518229", "1482442696"
ORDER = ScanOrder(1, 7, 1)


@dataclass
class Cloud:
    client: Any
    s3: Any

    def seed(self, stream: Stream, *findings: Finding, scans: tuple[ScanRecord, ...] = (), **state: Any) -> None:
        events = [(f, Event(f.finding_id, EventType.OPENED, ORDER, f.opened_at, "a" * 40, "1.0")) for f in findings]
        stored = [StoredFinding(f, ORDER) for f in findings]
        record = StreamRecord(1, StreamState(ORDER, state.get("success", NOW)))
        DynamoHistory(self.client, TABLE).seed(stream, stored, events, scans, record)


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> Iterator[Cloud]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    with mock_aws():
        client, s3 = boto3.client("dynamodb"), boto3.client("s3")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("PK", "SK", "G1PK", "G1SK")],
            KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "gsi1",
                    "KeySchema": [
                        {"AttributeName": "G1PK", "KeyType": "HASH"},
                        {"AttributeName": "G1SK", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": "us-east-2"})
        yield Cloud(client, s3)


def finding(number: int, severity: Severity | None, days: int = 1, status: Status = Status.OPEN) -> Finding:
    identity = CheckovIdentity(f"SC-SAMPLE-{number}", "template.yaml", "Sample", 1)
    since = NOW - timedelta(days=days)
    solved = NOW if status is Status.SOLVED else None
    return Finding(
        f"{number:032x}",
        key_of(identity),
        identity,
        status,
        severity,
        Attributes(line=3),
        since,
        "a" * 40,
        since,
        solved,
    )


def event(route: str, query: dict[str, str] | None = None, claims: dict[str, str] = CLAIMS, **path: str) -> Any:
    context = {"requestId": "request-1", "authorizer": {"jwt": {"claims": claims}}}
    return {"routeKey": route, "requestContext": context, "queryStringParameters": query, "pathParameters": path}


def get(cloud: Cloud, route: str, query: dict[str, str] | None = None, **path: str) -> tuple[int, Any]:
    reader = FindingsReader(cloud.client, TABLE)
    app = build_findings(SETTINGS, Directory(member()), reader, lambda: NOW, NoExceptions())
    response = app(event(f"GET /api/{route}", query, CLAIMS, **path))
    return response["statusCode"], json.loads(response["body"])


def numbers(body: Any) -> list[int]:
    return [int(each["finding_id"], 16) for each in body["findings"]]


def test_the_list_is_ordered_and_every_filter_applies_together(cloud: Cloud) -> None:
    cloud.seed(
        Stream(PUBLIC, Tool.CHECKOV),
        finding(1, None),
        finding(2, Severity.HIGH, days=2),
        finding(3, Severity.HIGH, days=9, status=Status.REOPENED),
        finding(4, Severity.CRITICAL),
        finding(5, Severity.HIGH, status=Status.SOLVED),
    )
    cloud.seed(Stream(PRIVATE, Tool.CHECKOV), finding(6, Severity.HIGH, days=5))
    cloud.seed(Stream("999", Tool.CHECKOV), finding(7, Severity.CRITICAL))  # not registered

    status, body = get(cloud, "findings")

    assert (status, numbers(body), body["total"], body["next"]) == (200, [4, 3, 6, 2, 1], 5, None)
    assert body["findings"][2]["repository"] == "hidden"
    together = {"repository": PUBLIC, "tool": "checkov", "severity": "high", "state": "reopened"}
    assert numbers(get(cloud, "findings", together)[1]) == [3]
    assert numbers(get(cloud, "findings", together | {"state": "open"})[1]) == [2]
    assert numbers(get(cloud, "findings", together | {"state": "solved"})[1]) == [5]
    assert numbers(get(cloud, "findings", together | {"tool": "gitleaks"})[1]) == []
    assert numbers(get(cloud, "findings", {"severity": "no_severity"})[1]) == [1]


@pytest.mark.parametrize(
    ("severity", "days", "overdue"),
    [
        (Severity.CRITICAL, 7, False),
        (Severity.CRITICAL, 8, True),
        (Severity.HIGH, 30, False),
        (Severity.HIGH, 31, True),
        (Severity.MEDIUM, 400, False),
        (None, 400, False),
    ],
)
def test_overdue_counts_from_the_last_opening(
    cloud: Cloud, severity: Severity | None, days: int, overdue: bool
) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), finding(1, severity, days, Status.REOPENED))

    [listed] = get(cloud, "findings")[1]["findings"]

    assert (listed["days_open"], listed["overdue"]) == (days, overdue)


def test_a_solved_finding_stops_counting_and_is_never_overdue(cloud: Cloud) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), finding(1, Severity.CRITICAL, 40, Status.SOLVED))

    [listed] = get(cloud, "findings", {"state": "solved"})[1]["findings"]

    assert (listed["days_open"], listed["overdue"]) == (40, False)


def test_pages_of_200_continue_after_the_last_one(cloud: Cloud) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), *(finding(n, Severity.LOW) for n in range(1, 202)))

    first = get(cloud, "findings")[1]
    second = get(cloud, "findings", {"cursor": first["next"]})[1]

    assert (len(first["findings"]), first["total"], second["total"]) == (200, 201, 201)
    assert (numbers(second), second["next"]) == ([201], None)


def test_a_reopened_finding_shows_its_whole_history_also_after_it_moved(cloud: Cloud) -> None:
    identity = PipAuditIdentity("requirements.txt", "samplelib", frozenset({"SAMPLE-2", "SAMPLE-1"}))
    old = finding(1, Severity.HIGH, 30)
    new = Finding(
        old.finding_id,
        key_of(identity),
        identity,
        Status.REOPENED,
        Severity.HIGH,
        Attributes(versions=("1.0.0",)),
        old.opened_at,
        "a" * 40,
        NOW - timedelta(days=3),
    )
    stream = Stream(PUBLIC, Tool.PIP_AUDIT)
    types = (EventType.OPENED, EventType.NOT_EVALUATED, EventType.SOLVED, EventType.REOPENED)
    events = [
        (old, Event(old.finding_id, kind, ScanOrder(1, run, 1), NOW, "b" * 40, None)) for run, kind in enumerate(types)
    ]
    history = DynamoHistory(cloud.client, TABLE)
    history.seed(stream, [StoredFinding(new, ORDER)], events, [], StreamRecord(1, StreamState(ORDER, NOW)))
    moved = {"PK": {"S": f"S#{PUBLIC}#pip-audit"}, "SK": {"S": str(old.key)}, "replaced_by": {"S": str(new.key)}}
    cloud.client.put_item(TableName=TABLE, Item=moved)

    status, body = get(cloud, "findings/{id}", id=old.finding_id)

    assert status == 200
    assert [each["type"] for each in body["history"]] == ["opened", "solved", "reopened"]
    assert (body["rule"], body["package"], body["versions"]) == ("SAMPLE-1", "samplelib", ["1.0.0"])
    assert (body["state"], body["days_open"], body["last_seen"]) == ("reopened", 3, NOW.isoformat())
    assert get(cloud, "findings/{id}", id="f" * 32) == (404, {"code": "not_found"})


def scan(run: int, days: int, reason: FailureReason | None = None) -> ScanRecord:
    outcome = Outcome.FAILED if reason else Outcome.PROCESSED
    return ScanRecord(ScanOrder(1, run, 1), NOW - timedelta(days=days), "c" * 40, "1.0", outcome, reason)


SCANS = (scan(3, 1), scan(2, 2, FailureReason.BAD_SCHEMA), scan(1, 365))


def test_the_scans_newest_first_with_what_is_left_of_each_report(cloud: Cloud) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), scans=SCANS)
    cloud.seed(Stream(PRIVATE, Tool.GITLEAKS), scans=(scan(1, 0),))

    status, body = get(cloud, "scans")

    assert status == 200
    assert [(s["repository"], s["report"]) for s in body["scans"]] == [
        ("hidden", "available"),
        ("nubesegura-aws-cfn-hooks", "available"),
        ("nubesegura-aws-cfn-hooks", "not_kept"),
        ("nubesegura-aws-cfn-hooks", "deleted"),
    ]
    only = get(cloud, "scans", {"repository": PUBLIC, "tool": "checkov"})[1]
    assert [s["run"] for s in only["scans"]] == [str(each.order) for each in SCANS]


def test_a_scan_shows_its_count_and_an_older_item_none(cloud: Cloud) -> None:
    stream = Stream(PUBLIC, Tool.CHECKOV)
    counted = replace(scan(3, 1), findings_count=2), replace(scan(2, 2), findings_count=0), scan(1, 3)
    cloud.seed(stream, scans=counted)
    # Stored before the count existed: the item does not have the attribute.
    cloud.client.update_item(
        TableName=TABLE,
        Key={"PK": {"S": f"S#{PUBLIC}#checkov"}, "SK": {"S": f"R#{counted[2].order}"}},
        UpdateExpression="REMOVE findings_count",
    )

    assert [s["findings_count"] for s in get(cloud, "scans")[1]["scans"]] == [2, 0, None]


def test_the_scans_come_in_pages(cloud: Cloud) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), scans=tuple(scan(run, run) for run in range(1, 202)))

    first = get(cloud, "scans")[1]
    second = get(cloud, "scans", {"cursor": first["next"]})[1]

    assert (len(first["scans"]), [s["run"] for s in second["scans"]], second["next"]) == (
        200,
        ["0001-0000000201-0001"],
        None,
    )


@pytest.mark.parametrize(
    ("route", "query", "path"),
    [
        ("findings", {"state": "all"}, {}),
        ("findings", {"tool": "trivy"}, {}),
        ("findings", {"severity": "high,low"}, {}),
        ("findings", {"repository": "999"}, {}),
        ("findings", {"repository": "T1"}, {}),
        ("findings", {"cursor": "x"}, {}),
        ("findings", {"other": "1"}, {}),
        ("findings", {"tool": ""}, {}),
        ("findings/{id}", None, {"id": "STATE"}),
        ("findings/{id}", {"tool": "checkov"}, {"id": "0" * 32}),
        ("scans", {"state": "open"}, {}),
        ("scans", {"cursor": "2030#1#x"}, {}),
    ],
)
def test_an_invalid_parameter_never_reaches_the_table(
    cloud: Cloud, route: str, query: dict[str, str] | None, path: dict[str, str]
) -> None:
    calls: list[str] = []
    cloud.client.meta.events.register("before-call.dynamodb", lambda model, **_: calls.append(model.name))

    assert get(cloud, route, query, **path) == (400, {"code": "bad_request"})
    assert calls == []


def download(cloud: Cloud, repository_id: str = PUBLIC, run: int = 3, tool: str = "checkov") -> dict[str, Any]:
    reports = S3ReportStore(cloud.s3, BUCKET)
    app = build_report(SETTINGS, Directory(member()), FindingsReader(cloud.client, TABLE), reports, lambda: NOW)
    route = "GET /api/scans/{repository_id}/{tool}/{order}/report"
    return app(event(route, repository_id=repository_id, tool=tool, order=f"0001-{run:010d}-0001"))


def test_the_largest_report_is_delivered_as_it_is_stored(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), scans=SCANS)
    stored = gzip.compress(b"{}", mtime=0).ljust(MAX_COMPRESSED_BYTES, b"\0")
    cloud.s3.put_object(Bucket=BUCKET, Key=f"reports/{PUBLIC}/checkov/{SCANS[0].order}.json.gz", Body=stored)

    response = download(cloud)

    assert (response["statusCode"], response["isBase64Encoded"]) == (200, True)
    assert base64.b64decode(response["body"]) == stored
    assert len(json.dumps(response)) < 6 * 1024 * 1024
    assert response["headers"] == {
        "content-type": "application/json",
        "content-encoding": "gzip",
        "content-disposition": f'attachment; filename="{PUBLIC}-checkov-{SCANS[0].order}.json"',
        "cache-control": "no-store",
    }
    [line] = logged(capsys)
    assert (line["route"], line["result"], line["user"]) == ("report", "ok", "opaque-user")
    assert (line["repository_id"], line["tool"], line["run"]) == (int(PUBLIC), "checkov", str(SCANS[0].order))


@pytest.mark.parametrize(
    ("changes", "status", "code"),
    [
        ({"run": 2}, 404, "not_kept"),
        ({"run": 1}, 410, "deleted"),
        ({"run": 9}, 404, "not_found"),
        ({"repository_id": "999"}, 404, "not_found"),
        ({"repository_id": "T1"}, 400, "bad_request"),
        ({"tool": "../x"}, 400, "bad_request"),
        ({"run": 10**10}, 400, "bad_request"),
        # The scan is recent, the object is not there: a failure, not a deletion.
        ({"run": 3}, 503, "unavailable"),
    ],
)
def test_a_report_that_cannot_be_delivered(cloud: Cloud, changes: dict[str, Any], status: int, code: str) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), scans=SCANS)

    response = download(cloud, **changes)

    assert (response["statusCode"], json.loads(response["body"])["code"]) == (status, code)


@pytest.mark.parametrize(
    ("claims", "status"),
    [(CLAIMS, 403), (CLAIMS | {"token_use": "access"}, 401)],
)
def test_only_secops_reads_findings_and_reports(claims: dict[str, str], status: int) -> None:
    other = Directory(member(member=False))
    nothing: Any = object()  # any read would fail with 500
    findings_app = build_findings(SETTINGS, other, nothing, None, nothing, nothing)
    for app, route in (
        (findings_app, "findings"),
        (findings_app, "findings/{id}"),
        (findings_app, "scans"),
        (findings_app, "exceptions"),
        (findings_app, "exceptions/{id}"),
        (findings_app, "exception-form"),
        (build_report(SETTINGS, other, nothing, nothing), "scans/{repository_id}/{tool}/{order}/report"),
    ):
        response = app(event(f"GET /api/{route}", {"state": "invalid"}, claims))

        assert response["statusCode"] == status
        assert sorted(json.loads(response["body"])) == ["code"]


@pytest.mark.parametrize("function", ["findings", "report"])
def test_each_handler_is_wired_at_cold_start_and_closes_on_a_wrong_setting(
    function: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in (SETTINGS | {"AWS_DEFAULT_REGION": "us-east-2"}).items():
        monkeypatch.setenv(name, value)
    handler = importlib.import_module(f"services.{function}.handler")
    closed = importlib.import_module(f"services.{function}.app").build(SETTINGS | {"HISTORY_TABLE": ""})

    assert handler.lambda_handler({}, None)["statusCode"] == 401
    assert closed({})["statusCode"] == 503


@pytest.mark.parametrize("reason", [FailureReason.EMPTY_SCOPE, FailureReason.TOO_LARGE])
@pytest.mark.parametrize(("tool_version", "kept"), [("1.0", True), (None, False)], ids=["original", "mark"])
def test_an_original_that_processing_failed_is_offered_and_delivered(
    cloud: Cloud, reason: FailureReason, tool_version: str | None, kept: bool
) -> None:
    failed = ScanRecord(ScanOrder(1, 3, 1), NOW, "c" * 40, tool_version, Outcome.FAILED, reason)
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), scans=(failed,))
    cloud.s3.put_object(Bucket=BUCKET, Key=f"reports/{PUBLIC}/checkov/{failed.order}.json.gz", Body=b"stored")

    [listed] = get(cloud, "scans")[1]["scans"]

    assert listed["report"] == ("available" if kept else "not_kept")
    assert download(cloud)["statusCode"] == (200 if kept else 404)


def test_a_cursor_keeps_the_filters(cloud: Cloud) -> None:
    cloud.seed(Stream(PUBLIC, Tool.CHECKOV), *(finding(n, Severity.LOW) for n in range(1, 202)))
    cloud.seed(Stream(PRIVATE, Tool.CHECKOV), finding(300, Severity.LOW), finding(301, Severity.HIGH))
    only = {"repository": PUBLIC, "tool": "checkov", "severity": "low", "state": "open"}

    first = get(cloud, "findings", only)[1]
    second = get(cloud, "findings", only | {"cursor": first["next"]})[1]

    assert (second["total"], numbers(second), second["next"]) == (201, [201], None)


def test_a_page_of_huge_rows_closes_before_the_answer_limit(cloud: Cloud) -> None:
    # Texts that the contract accepts and that grow the most when written as JSON.
    wide = "\U0001f600" * 256
    identity = PipAuditIdentity("requirements.txt", "samplelib", frozenset({"SAMPLE-1"}))
    versions = Attributes(versions=(wide,) * 40, fix_versions=(wide,) * 40)
    huge = [replace(finding(n, Severity.LOW), identity=identity, attributes=versions) for n in range(1, 41)]
    huge = [replace(each, key=FindingKey(1, each.finding_id)) for each in huge]
    cloud.seed(Stream(PUBLIC, Tool.PIP_AUDIT), *huge)
    reader = FindingsReader(cloud.client, TABLE)
    app = build_findings(SETTINGS, Directory(member()), reader, lambda: NOW, NoExceptions())

    seen: list[int] = []
    query: dict[str, str] | None = None
    for _ in range(10):
        response = app(event("GET /api/findings", query))
        assert len(json.dumps(response)) < 6 * 1024 * 1024
        body = json.loads(response["body"])
        seen += numbers(body)
        assert body["total"] == 40
        if body["next"] is None:
            break
        query = {"cursor": body["next"]}

    assert seen == list(range(1, 41))


def test_the_findings_that_became_one_show_both_histories_from_either_address(cloud: Cloud) -> None:
    stream = Stream(PUBLIC, Tool.PIP_AUDIT)
    identity = PipAuditIdentity("requirements.txt", "samplelib", frozenset({"SAMPLE-1"}))
    old, survivor = (
        replace(finding(n, Severity.HIGH), identity=identity, key=FindingKey(n, str(n) * 64)) for n in (1, 2)
    )
    cloud.seed(stream, old, survivor)
    history = DynamoHistory(cloud.client, TABLE)
    record = history.records()[stream]
    moves = [Move(StoredFinding(old, ORDER), survivor.key, None)]
    history.migrate(stream, record, moves, Pending(ORDER, NOW, "a" * 40, False))

    for address in (old, survivor):
        body = get(cloud, "findings/{id}", id=address.finding_id)[1]

        assert (body["finding_id"], len(body["history"])) == (survivor.finding_id, 2)


@pytest.mark.parametrize(
    ("route", "path"),
    [("findings", {}), ("findings/{id}", {"id": "0" * 32}), ("scans", {}), ("report", {})],
)
def test_a_history_that_cannot_be_read_gives_503(cloud: Cloud, route: str, path: dict[str, str]) -> None:
    cloud.client.delete_table(TableName=TABLE)

    if route == "report":
        assert download(cloud)["statusCode"] == 503
    else:
        assert get(cloud, route, None, **path)[0] == 503
