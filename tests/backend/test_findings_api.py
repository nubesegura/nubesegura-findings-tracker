"""The routes of stage 3, `findings` and `report`, over the table and the bucket of moto."""

import base64
import gzip
import importlib
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws
from tests.backend.test_state_api import CLAIMS, ENVIRON, Directory, NoExceptions, logged, member

from findings_tracker.adapters.findings_reader import FindingsReader
from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.adapters.state_reader import StateReader
from findings_tracker.application.migrate import Move, StoredFinding
from findings_tracker.application.process import Pending, Stream, StreamRecord
from findings_tracker.application.read_findings import Filters, History, Listed, ReadFindings, ReceivedScan
from findings_tracker.domain.coverage import CheckovMark, GitleaksMark, Match, PipAuditMark, Result
from findings_tracker.domain.exception_record import ExceptionRecord, RecordType
from findings_tracker.domain.history import (
    Cause,
    Event,
    EventType,
    Finding,
    Image,
    Outcome,
    ScanRecord,
    Status,
    StreamState,
)
from findings_tracker.domain.identity import (
    Attributes,
    CheckovIdentity,
    EcrIdentity,
    FindingKey,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
    key_of,
)
from findings_tracker.domain.registry import load_registry
from findings_tracker.domain.report import MAX_COMPRESSED_BYTES, FailureReason, ScanOrder, Severity, Tool
from services.findings.app import build as build_findings
from services.report.app import build as build_report
from services.state.app import build as build_state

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


class Stored:
    """The active findings and the marks in memory, for the rules that do not depend on the table."""

    def __init__(self, listed: list[Listed], marks: list[ExceptionRecord]) -> None:
        self.rows, self.marks = listed, marks

    def records(self) -> dict[Stream, StreamRecord]:
        return {}

    def listed(self, *, solved: bool) -> list[Listed]:
        return self.rows

    def history(self, finding_id: str) -> History:
        [row] = [each for each in self.rows if each.finding.finding_id == finding_id]
        opened = Event(finding_id, EventType.OPENED, ORDER, row.finding.open_since, "a" * 40, "1.0")
        return History(row.stream, row.finding, [opened])

    def received(self, before: str | None) -> list[ReceivedScan]:
        return []

    def all(self) -> list[ExceptionRecord]:
        return self.marks


def read_of(stored: Stored) -> ReadFindings:
    registry = load_registry(Path(ENVIRON["REGISTRY_FILE"]).read_bytes())
    return ReadFindings(registry, stored, stored, {}, lambda: NOW)


def listed(number: int, tool: Tool, identity: Identity, days: int, position: str) -> Listed:
    base = finding(number, Severity.HIGH, days)
    return Listed(position, Stream(PUBLIC, tool), replace(base, identity=identity, key=key_of(identity)))


def marked(name: str, scope: Match) -> ExceptionRecord:
    since = NOW - timedelta(days=45)
    return ExceptionRecord(name, name, int(PUBLIC), RecordType.FALSE_POSITIVE, scope, "sample", since, "someone")


def identity_of(tool: Tool, place: int, result: int) -> Identity:
    if tool is Tool.CHECKOV:
        return CheckovIdentity("SC-SAMPLE-1", "template.yaml", f"Sample{place}", result)
    if tool is Tool.GITLEAKS:
        return GitleaksIdentity("sample-rule", "sample.txt", "a" * 40, frozenset({"a" * 40}), result, False, place)
    return PipAuditIdentity("requirements.txt", f"samplelib{place}", frozenset({f"SAMPLE-{result}"}))


def test_the_marks_of_places_with_several_results_answer_as_before() -> None:
    # Two results at each place, opened 50 and 40 days ago; the counts 1, 2 and 3 are under, at and over them.
    wanted = [
        (100 * t + 10 * place + result, tool, place, result)
        for result in (1, 2)
        for t, tool in ((3, Tool.GITLEAKS), (1, Tool.CHECKOV), (2, Tool.PIP_AUDIT))
        for place in (1, 2, 3)
    ]
    rows = [
        listed(number, tool, identity_of(tool, place, result), 60 - 10 * result, f"{position:02d}")
        for position, (number, tool, place, result) in enumerate(wanted)
    ]
    marks = [marked(f"c{n}", CheckovMark("SC-SAMPLE-1", "template.yaml", f"Sample{n}", n)) for n in (1, 2, 3)]
    marks += [marked(f"g{n}", GitleaksMark("sample-rule", "sample.txt", "a" * 40, n, n)) for n in (1, 2, 3)]
    marks += [marked("p1", PipAuditMark("requirements.txt", "samplelib1", frozenset({"SAMPLE-2"})))]
    read = read_of(Stored(rows, marks))

    def shown(filters: Filters, after: str | None = None) -> list[tuple[int, str | None, int | None, bool]]:
        page = read.page(filters, after)
        return [
            (int(each.finding.finding_id, 16), each.cover.id if each.cover else None, each.days_left, each.overdue)
            for each in page.findings
        ]

    def detail(number: int) -> tuple[int | None, list[tuple[str, int]]]:
        found = read.detail(f"{number:032x}")
        return found.count, [(each.type.value, (NOW - each.at).days) for each in found.events]

    opened = [(311, None, -15, True), (111, None, -15, True), (211, None, -20, True), (221, None, -20, True)]
    opened += [(231, None, -20, True), (312, None, -10, True), (112, None, -10, True), (222, None, -10, True)]
    opened += [(232, None, -10, True)]
    assert shown(Filters()) == opened
    assert shown(Filters(), read.page(Filters()).positions[2]) == opened[3:]
    covered = shown(Filters(covered=Result.FALSE_POSITIVE))
    assert covered == [
        (321, "g2", 25, False),
        (331, "g3", 25, False),
        (121, "c2", 25, False),
        (131, "c3", 25, False),
        (322, "g2", 30, False),
        (332, "g3", 30, False),
        (122, "c2", 30, False),
        (132, "c3", 30, False),
        (212, "p1", 30, False),
    ]
    exceeded = (2, [("opened", 50), ("false_positive", 45), ("count_exceeded", 40)])
    assert detail(111) == detail(311) == exceeded
    assert detail(122) == detail(332) == (2, [("opened", 40), ("false_positive", 40)])
    assert detail(212) == (1, [("opened", 40), ("false_positive", 40)])


@pytest.mark.parametrize("same_place", [False, True], ids=["different-places", "same-place"])
def test_ten_thousand_findings_of_one_stream_are_assessed_in_time(same_place: bool) -> None:
    rows = [
        listed(n, Tool.CHECKOV, identity_of(Tool.CHECKOV, 0 if same_place else n, n), 40, f"{n:05d}")
        for n in range(10_000)
    ]
    stored = Stored(rows, [marked("c", CheckovMark("SC-SAMPLE-1", "template.yaml", "Sample0", 10_000))])
    read = read_of(stored)

    started = time.process_time()
    assessed = read.active(stored.all(), NOW)

    assert time.process_time() - started < 2
    assert sum(each.shown.cover is not None for each in assessed) == (10_000 if same_place else 1)


ECR = Path(__file__).parents[1] / "data/ecr"
ECR_NOW = datetime(2030, 1, 21, 12, tzinfo=UTC)
ECR_DETAILS = ("open", "informational", "not_reported", "image_retired", "reopened", "other_tool")


def example(name: str) -> Any:
    return json.loads((ECR / f"{name}.json").read_text(encoding="utf-8"))


def moment(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def stored_as(shown: Any) -> tuple[Finding, list[Event]]:
    """The finding that a row or a detail of the examples shows, with its history."""
    identity: Identity
    match shown["tool"]:
        case "ecr":
            identity = EcrIdentity(shown["image"], shown["package"] or "", shown["rule"])
        case "pip-audit":
            identity = PipAuditIdentity(shown["file"], shown["package"], frozenset({shown["rule"]}))
        case _:
            commits = frozenset({"d" * 40})
            identity = GitleaksIdentity(shown["rule"], shown["file"], "d" * 40, commits, 1, False, shown["line"])
    image = None
    if shown["state"] == "solved" and shown.get("image_commit"):
        scanned = datetime.fromisoformat(shown["image_scanned_at"])
        image = Image(shown["image"], shown["image_commit"], shown["image_digest"], scanned)
    finding = Finding(
        shown["finding_id"],
        key_of(identity),
        identity,
        Status(shown["state"]),
        Severity(shown["severity"]) if shown["severity"] else None,
        Attributes(line=shown["line"], versions=tuple(shown["versions"])),
        datetime.fromisoformat(shown["opened_at"]),
        shown.get("opened_commit", "d" * 40),
        datetime.fromisoformat(shown["open_since"]),
        moment(shown["solved_at"]),
        shown.get("solved_commit"),
        moment(shown.get("last_seen")) if shown["state"] == "solved" else None,
        image,
    )
    opened = {"type": "opened", "at": shown["opened_at"], "commit": finding.opened_commit, "cause": None}
    events = [
        Event(
            finding.finding_id,
            EventType(each["type"]),
            ScanOrder(1, number, 1),
            datetime.fromisoformat(each["at"]),
            each["commit"],
            each.get("tool_version", "1.0"),
            Cause(each["cause"]) if each["cause"] else None,
        )
        for number, each in enumerate(shown.get("history", [opened]), start=1)
    ]
    return finding, events


def seed_examples(cloud: Cloud) -> None:
    rows = [*example("findings_all")["findings"], *example("findings_solved")["findings"]]
    shown = {each["finding_id"]: each for each in rows}
    shown |= {each["finding_id"]: each for each in (example(f"finding_{name}") for name in ECR_DETAILS)}
    scans: dict[tuple[int, Tool], list[ScanRecord]] = {}
    for each in example("scans")["scans"]:
        reason = FailureReason(each["reason"]) if each["reason"] else None
        scan = ScanRecord(
            ScanOrder(*map(int, each["run"].split("-"))),
            datetime.fromisoformat(each["at"]),
            each["commit"],
            each["tool_version"],
            Outcome(each["outcome"]),
            reason,
            each["findings_count"],
        )
        scans.setdefault((each["repository_id"], Tool.ECR), []).append(scan)
    for stream in ((900001, Tool.PIP_AUDIT), (900005, Tool.GITLEAKS)):
        at = datetime(2030, 1, 21, 6, tzinfo=UTC)
        scans[stream] = [ScanRecord(ORDER, at, "d" * 40, "1.0", Outcome.PROCESSED, None, 1)]
    detail = example("finding_open")
    images = {
        900001: tuple(
            Image(name, detail["image_commit"], detail["image_digest"], datetime(2030, 1, 21, 7, 20, tzinfo=UTC))
            for name in ("ecr-useast2-demo-shop-api-org", "ecr-useast2-demo-shop-worker-org")
        ),
        900003: (Image(detail["image"], "e" * 40, detail["image_digest"], datetime(2030, 1, 18, 6, 55, tzinfo=UTC)),),
    }
    for (repository, tool), listed in scans.items():
        found = [
            stored_as(each)
            for each in shown.values()
            if (each["repository_id"], each["tool"]) == (repository, tool.value)
        ]
        totals: dict[Severity | None, int] = {}
        for finding, _ in found:
            if finding.is_open:
                totals[finding.severity] = totals.get(finding.severity, 0) + 1
        last = max(listed, key=lambda scan: scan.order)
        success = last.at if last.outcome is Outcome.PROCESSED else None
        state = StreamState(last.order, success, images.get(repository, ()) if tool is Tool.ECR else ())
        DynamoHistory(cloud.client, TABLE).seed(
            Stream(str(repository), tool),
            [StoredFinding(finding, ORDER) for finding, _ in found],
            [(finding, event) for finding, events in found for event in events],
            listed,
            StreamRecord(1, state, None, last, totals),
        )


def test_the_routes_answer_the_examples_of_the_images(cloud: Cloud, tmp_path: Path) -> None:
    seed_examples(cloud)
    registered = {
        900001: ("demo-shop", ("pip-audit", "ecr")),
        900002: ("demo-batch", ("ecr",)),
        900003: ("demo-ledger", ("ecr",)),
        900004: ("demo-portal", ("ecr",)),
        900005: ("demo-tools", ("gitleaks",)),
    }
    repositories = [
        {
            "repository_id": repository_id,
            "visibility": "public",
            "name": name,
            "branch": "main",
            "workflows": {tool: ".github/workflows/sample.yml" for tool in tools},
            "epoch": 1,
        }
        for repository_id, (name, tools) in registered.items()
    ]
    registry = tmp_path / "repositories.json"
    registry.write_text(json.dumps({"repository_owner_id": 1, "repositories": repositories}))
    settings = SETTINGS | {"REGISTRY_FILE": str(registry)}
    reader = FindingsReader(cloud.client, TABLE)
    app = build_findings(settings, Directory(member()), reader, lambda: ECR_NOW, NoExceptions())

    def answer(route: str, query: dict[str, str] | None = None, **path: str) -> Any:
        return json.loads(app(event(f"GET /api/{route}", query, CLAIMS, **path))["body"])

    state = build_state(
        settings, Directory(member()), StateReader(cloud.client, TABLE), lambda: ECR_NOW, NoExceptions()
    )
    assert json.loads(state(event("GET /api/state"))["body"]) == example("state")
    for name, query in (
        ("findings", {"tool": "ecr"}),
        ("findings_none", {"tool": "ecr", "repository": "900003"}),
        ("findings_all", None),
        ("findings_informational", {"severity": "informational"}),
        ("findings_solved", {"tool": "ecr", "state": "solved"}),
    ):
        assert answer("findings", query) == example(name), name
    for name in ECR_DETAILS:
        expected = example(f"finding_{name}")
        assert answer("findings/{id}", id=expected["finding_id"]) == expected, name
    # The example of the scans is a first page: everything here fits in one.
    assert answer("scans", {"tool": "ecr"}) == example("scans") | {"next": None}
    assert answer("exception-form") == example("exception_form")
    informational = example("findings_informational")["findings"][0]
    cursor = f"45#{informational['opened_at']}#{informational['finding_id']}"
    assert [each["severity"] for each in answer("findings", {"cursor": cursor})["findings"]] == [None]


def test_ten_thousand_findings_of_images_are_assessed_in_time() -> None:
    identities = [EcrIdentity("ecr-useast2-demo-shop-api-org", "samplelib", f"CVE-2099-{n}") for n in range(10_000)]
    stored = Stored([listed(n, Tool.ECR, each, 40, f"{n:05d}") for n, each in enumerate(identities)], [])
    read = read_of(stored)

    started = time.process_time()

    assert len(read.active(stored.all(), NOW)) == 10_000
    assert time.process_time() - started < 2


def test_an_open_finding_shows_its_own_image_among_several(cloud: Cloud) -> None:
    first = Image("ecr-useast2-demo-shop-api-org", "a" * 40, "sha256:" + "a" * 64, NOW - timedelta(hours=2))
    second = Image("ecr-useast2-demo-shop-jobs-org", "b" * 40, "sha256:" + "b" * 64, NOW - timedelta(hours=1))
    identity = EcrIdentity(second.name, "samplelib", "CVE-2099-0001")
    shown = replace(finding(1, Severity.HIGH), key=key_of(identity), identity=identity)
    record = StreamRecord(1, StreamState(ORDER, NOW, (first, second)))
    history = DynamoHistory(cloud.client, TABLE)
    opened = Event(shown.finding_id, EventType.OPENED, ORDER, shown.opened_at, "a" * 40, "basic-1")
    history.seed(Stream(PUBLIC, Tool.ECR), [StoredFinding(shown, ORDER)], [(shown, opened)], [], record)

    body = get(cloud, "findings/{id}", id=shown.finding_id)[1]

    assert (body["image_commit"], body["image_digest"], body["image_scanned_at"]) == (
        second.commit,
        second.digest,
        second.scanned_at.isoformat(),
    )
