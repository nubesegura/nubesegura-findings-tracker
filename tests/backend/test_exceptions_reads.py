"""The reads of the exceptions and what they change in the findings and the repositories (design 2.3 and 3.1), over
moto. The shared JSON of `tests/data/exceptions` is what these handlers answer."""

import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from tests.backend.test_findings_api import BUCKET, SETTINGS, TABLE, Cloud, cloud, event
from tests.backend.test_state_api import CLAIMS, Directory, member

from findings_tracker.adapters.exceptions_table import ExceptionsTable, item_of
from findings_tracker.adapters.findings_reader import FindingsReader
from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.state_reader import StateReader
from findings_tracker.application.migrate import StoredFinding
from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.domain.coverage import CheckovScope, GitleaksMark, PipAuditMark, SoftwareScope
from findings_tracker.domain.exception_record import Action, ExceptionRecord, RecordType, Revision
from findings_tracker.domain.history import Event, EventType, Finding, Outcome, ScanRecord, Status, StreamState
from findings_tracker.domain.identity import (
    Attributes,
    CheckovIdentity,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
    key_of,
)
from findings_tracker.domain.report import ScanOrder, Severity, Tool
from services.findings.app import build as build_findings
from services.state.app import build as build_state

__all__ = ["cloud"]

EXAMPLES = Path(__file__).parents[1] / "data/exceptions"
NOW = datetime(2030, 1, 21, 12, tzinfo=UTC)
EXCEPTIONS = "sample-exceptions"
ORDER = ScanOrder(1, 7, 1)
WEB, TOOLS = 1516158196, 1516158250


def at(day: str, hour: int = 9) -> datetime:
    return datetime.fromisoformat(f"{day}T{hour:02d}:00:00+00:00")


def example(name: str) -> Any:
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture
def table(cloud: Cloud) -> Iterator[Any]:
    cloud.client.create_table(
        TableName=EXCEPTIONS,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("PK", "SK")],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
    )
    yield cloud.client


@pytest.fixture
def settings(tmp_path: Path) -> dict[str, str]:
    def entry(repository_id: int, name: str, *tools: str) -> dict[str, object]:
        workflows = {tool: ".github/workflows/sample.yml" for tool in tools}
        return {
            "repository_id": repository_id,
            "visibility": "public",
            "name": name,
            "branch": "main",
            "workflows": workflows,
            "epoch": 1,
        }

    registry = tmp_path / "repositories.json"
    repositories = [entry(WEB, "demo-web", "pip-audit", "gitleaks"), entry(TOOLS, "demo-tools", "checkov")]
    registry.write_text(json.dumps({"repository_owner_id": 1, "repositories": repositories}))
    return SETTINGS | {"REGISTRY_FILE": str(registry), "EXCEPTIONS_TABLE": EXCEPTIONS}


def record(number: int, type_: RecordType, scope: Any, repository: int = WEB, **more: Any) -> ExceptionRecord:
    values: dict[str, Any] = {
        "reason": "No fixed version yet.",
        "created_at": at("2030-01-06"),
        "created_by": "sample.user",
    }
    values |= more
    changes = values.pop("changes", (Revision(values["created_at"], Action.REGISTER, values.get("last_day")),))
    key = f"{repository}#{type_.value}#{number:032x}#0001"
    return ExceptionRecord(str(number) * 32, key, repository, type_, scope, changes=changes, **values)


def store(client: Any, *records: ExceptionRecord) -> None:
    for each in records:
        client.put_item(TableName=EXCEPTIONS, Item=item_of(each))


def found(letter: str, identity: Identity, severity: Severity, opened: datetime, **attributes: Any) -> Finding:
    return Finding(
        letter * 32,
        key_of(identity),
        identity,
        Status.OPEN,
        severity,
        Attributes(**attributes),
        opened,
        "a" * 40,
        opened,
    )


def vulnerability(package: str = "samplelib", identifier: str = "SAMPLE-2030-0001") -> PipAuditIdentity:
    return PipAuditIdentity("requirements.txt", package, frozenset({identifier}))


def checkov() -> CheckovIdentity:
    return CheckovIdentity("SC-AWS-S3-001", "template.yaml", "AWS::S3::Bucket.Data", 1)


def leak(number: int = 1) -> GitleaksIdentity:
    return GitleaksIdentity("generic-api-key", "src/sample.txt", "a" * 40, frozenset({"a" * 40}), number, False, 12)


def seed(
    client: Any,
    repository: int,
    tool: Tool,
    *findings: Finding,
    rules: tuple[str, ...] = (),
    totals: dict[Severity | None, int] | None = None,
) -> None:
    events = [(f, Event(f.finding_id, EventType.OPENED, ORDER, f.opened_at, "a" * 40, "1.0")) for f in findings]
    scan = ScanRecord(ORDER, NOW, "a" * 40, "1.0", Outcome.PROCESSED, None, len(findings))
    if totals is None:
        totals = {}
        for each in findings:
            totals[each.severity] = totals.get(each.severity, 0) + 1
    state = StreamRecord(1, StreamState(ORDER, NOW), None, scan, totals, rules_run=rules)
    stored = [StoredFinding(f, ORDER) for f in findings]
    DynamoHistory(client, TABLE).seed(Stream(str(repository), tool), stored, events, [], state)


def call(cloud: Cloud, settings: dict[str, str], route: str, *, now: datetime = NOW, **request: Any) -> Any:
    reader = FindingsReader(cloud.client, TABLE)
    app = build_findings(settings, Directory(member()), reader, lambda: now)
    path = {"id": request.pop("id")} if "id" in request else {}
    response = app(event(f"GET /api/{route}", request or None, CLAIMS, **path))
    return json.loads(response["body"])


def state(cloud: Cloud, settings: dict[str, str]) -> Any:
    reader = StateReader(cloud.client, TABLE)
    app = build_state(settings, Directory(member()), reader, lambda: NOW)
    return json.loads(app(event("GET /api/state"))["body"])


def test_the_handlers_answer_the_shared_examples(cloud: Cloud, table: Any, settings: dict[str, str]) -> None:
    library = found("a", vulnerability(), Severity.HIGH, at("2030-01-01", 8), versions=("1.0.0",))
    storage = found("c", checkov(), Severity.CRITICAL, at("2030-01-11", 8), line=3)
    seed(cloud.client, WEB, Tool.PIP_AUDIT, library)
    seed(cloud.client, WEB, Tool.GITLEAKS, found("b", leak(), Severity.HIGH, at("2030-01-15", 8), line=12))
    seed(cloud.client, TOOLS, Tool.CHECKOV, storage, rules=("SC-AWS-S3-002", "SC-AWS-S3-005"))
    listed = example("list")["exceptions"]
    software, revoked, expired, withdrawn, undone = listed

    def stored(shown: Any, number: int, type_: RecordType, scope: Any, **more: Any) -> ExceptionRecord:
        values = {
            "reason": shown["reason"],
            "created_at": datetime.fromisoformat(shown["created_at"]),
            "last_day": date.fromisoformat(shown["last_day"]) if shown["last_day"] else None,
            "version": int(shown["version"]),
        }
        if shown["updated_at"]:
            values |= {
                "updated_at": datetime.fromisoformat(shown["updated_at"]),
                "updated_by": shown["updated_by"],
                "ended_at": datetime.fromisoformat(shown["updated_at"]),
                "ended_by": shown["updated_by"],
            }
        return record(number, type_, scope, shown["repository_id"], **values, **more)

    identifiers = frozenset({"SAMPLE-2030-0001"})
    store(
        cloud.client,
        stored(software, 1, RecordType.SOFTWARE, SoftwareScope("samplelib", identifiers)),
        stored(revoked, 2, RecordType.REVOKED, GitleaksMark("generic-api-key", "src/sample.txt", "a" * 40, 12, 1)),
        stored(expired, 3, RecordType.CHECKOV, CheckovScope("SC-AWS-S3-002", "main", "AWS::S3::Bucket.Logs")),
        stored(withdrawn, 4, RecordType.CHECKOV, CheckovScope("SC-AWS-S3-005", "*", None)),
        stored(
            undone,
            5,
            RecordType.FALSE_POSITIVE,
            PipAuditMark("requirements.txt", "otherlib", frozenset({"SAMPLE-2030-0002"})),
        ),
    )
    after = {"last_day": "2030-02-15", "reason": "No fixed version yet."}
    audited = {"audit_id": "one", "action": "register", "at": software["created_at"], "by": "sample.user"}
    audited |= {"before": None, "after": after, "request": "request-1", "sub": "opaque-user"}
    for name, content in (("intent", audited), ("result", audited | {"result": "done"})):
        key = f"audit/{software['id']}/2030-01-06T090000-one-{name}.json"
        cloud.s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(content))

    assert call(cloud, settings, "exceptions") == example("list")
    assert call(cloud, settings, "exceptions/{id}", id=software["id"]) == example("detail")
    assert call(cloud, settings, "exception-form") == example("form")
    assert call(cloud, settings, "findings", state="accepted") == example("findings")
    assert call(cloud, settings, "findings", state="revoked") == example("findings_revoked")
    assert call(cloud, settings, "findings") == example("findings_open")
    assert call(cloud, settings, "findings", state="open")["total"] == 1
    assert call(cloud, settings, "findings/{id}", id="a" * 32) == example("finding")
    assert state(cloud, settings) == example("state")
    assert call(cloud, settings, "exceptions/{id}", id="9" * 32) == {"code": "not_found"}
    assert call(cloud, settings, "exceptions", state="expired") == {"code": "bad_request"}


def test_an_expiry_at_midnight_needs_no_scan_and_the_deadline_goes_on(
    cloud: Cloud, table: Any, settings: dict[str, str]
) -> None:
    # Design 2.3: critical (7 days), opened on 1 January, accepted from 6 to 20 January.
    seed(cloud.client, WEB, Tool.PIP_AUDIT, found("a", vulnerability(), Severity.CRITICAL, at("2030-01-01")))
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    store(cloud.client, record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 1, 20)))
    midnight = at("2030-01-21", 0)

    before = call(cloud, settings, "findings/{id}", id="a" * 32, now=midnight - timedelta(seconds=1))
    after = call(cloud, settings, "findings/{id}", id="a" * 32, now=midnight)

    assert (before["state"], before["overdue"], before["days_left"]) == ("accepted", False, 2)
    assert (after["state"], after["cover"], after["days_left"], after["overdue"]) == ("open", None, 2, False)
    assert [(each["type"], each["at"]) for each in after["history"]] == [
        ("opened", "2030-01-01T09:00:00+00:00"),
        ("accepted", "2030-01-06T09:00:00+00:00"),
        ("expired", "2030-01-21T00:00:00+00:00"),
    ]


def test_an_exception_older_than_its_finding_and_its_changes_are_dated_in_the_history(
    cloud: Cloud, table: Any, settings: dict[str, str]
) -> None:
    seed(cloud.client, WEB, Tool.PIP_AUDIT, found("a", vulnerability(), Severity.HIGH, at("2030-01-10")))
    changes = (
        Revision(at("2030-01-02"), Action.REGISTER, date(2030, 2, 1)),
        Revision(at("2030-01-12"), Action.CHANGE, date(2030, 3, 1)),
        Revision(at("2030-01-13"), Action.WITHDRAW, date(2030, 3, 1)),
    )
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    store(
        cloud.client,
        record(
            1,
            RecordType.SOFTWARE,
            scope,
            created_at=at("2030-01-02"),
            last_day=date(2030, 3, 1),
            ended_at=at("2030-01-13"),
            changes=changes,
        ),
    )

    detail = call(cloud, settings, "findings/{id}", id="a" * 32)

    assert [(each["type"], each["at"][:10], each["until"]) for each in detail["history"]] == [
        ("opened", "2030-01-10", None),
        ("accepted", "2030-01-10", "2030-02-01"),
        ("date_changed", "2030-01-12", "2030-03-01"),
        ("withdrawn", "2030-01-13", None),
    ]
    # 11 days open, 3 of them covered.
    assert (detail["state"], detail["days_left"]) == ("open", 30 - 8)


def test_a_second_secret_in_a_marked_line_stays_open(cloud: Cloud, table: Any, settings: dict[str, str]) -> None:
    opened = at("2030-01-15")
    seed(
        cloud.client,
        WEB,
        Tool.GITLEAKS,
        found("a", leak(), Severity.HIGH, opened),
        found("b", leak(2), Severity.HIGH, opened),
    )
    mark = GitleaksMark("generic-api-key", "src/sample.txt", "a" * 40, 12, 1)
    store(cloud.client, record(2, RecordType.FALSE_POSITIVE, mark))

    assert call(cloud, settings, "findings")["total"] == 2
    assert call(cloud, settings, "findings", state="false_positive")["total"] == 0


@pytest.mark.parametrize(
    ("indexed", "total", "open_high", "shown"),
    [
        # The index does not have a finding that the state already counts.
        (("samplelib",), 2, 1, "with_findings"),
        # The state does not count yet what the index already has.
        (("samplelib", "otherlib"), 1, 1, "with_findings"),
        (("samplelib",), 1, 0, "no_open_findings"),
    ],
)
def test_an_index_behind_the_state_does_not_hide_an_open_finding(
    cloud: Cloud,
    table: Any,
    settings: dict[str, str],
    indexed: tuple[str, ...],
    total: int,
    open_high: int,
    shown: str,
) -> None:
    findings = [
        found(letter, vulnerability(package), Severity.HIGH, at("2030-01-15"))
        for letter, package in zip("ab", indexed, strict=False)
    ]
    seed(cloud.client, WEB, Tool.PIP_AUDIT, *findings, totals={Severity.HIGH: total})
    seed(cloud.client, WEB, Tool.GITLEAKS)
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    store(cloud.client, record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 2, 1)))

    web = next(each for each in state(cloud, settings)["repositories"] if each["name"] == "demo-web")

    assert (web["open_by_severity"]["high"], web["state"], web["covered"]["accepted"]) == (open_high, shown, 1)


def test_one_repository_reads_only_its_own_exceptions(table: Any) -> None:
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-1"}))
    mine = record(1, RecordType.SOFTWARE, scope, 15, last_day=date(2030, 2, 1))
    # A longer number that starts the same, and an item whose key lies about its repository.
    longer = record(2, RecordType.SOFTWARE, scope, 151, last_day=date(2030, 2, 1))
    wrong = replace(record(3, RecordType.SOFTWARE, scope, 7), key="15#software#wrong#0001")
    store(table, mine, longer, wrong)

    assert ExceptionsTable(table, EXCEPTIONS).of_repository(15) == [mine]


def test_without_the_exceptions_nothing_is_shown(cloud: Cloud, settings: dict[str, str]) -> None:
    missing = boto3.client("dynamodb")
    reader = FindingsReader(missing, TABLE)
    app = build_findings(settings, Directory(member()), reader, lambda: NOW)

    for route in ("findings", "exceptions", "exception-form"):
        response = app(event(f"GET /api/{route}", None, CLAIMS))
        assert response["statusCode"] == (200 if route == "exception-form" else 503)


def history(cloud: Cloud, settings: dict[str, str], finding_id: str = "a" * 32) -> tuple[Any, list[tuple[str, str]]]:
    detail = call(cloud, settings, "findings/{id}", id=finding_id)
    return detail, [(each["type"], each["at"][:10]) for each in detail["history"]]


def test_a_place_over_its_count_is_open_again_and_keeps_what_was_paused(
    cloud: Cloud, table: Any, settings: dict[str, str]
) -> None:
    first = found("a", leak(), Severity.HIGH, at("2030-01-01", 8))
    second = found("b", leak(2), Severity.HIGH, at("2030-01-11", 8))
    seed(cloud.client, WEB, Tool.GITLEAKS, first, second)
    mark = GitleaksMark("generic-api-key", "src/sample.txt", "a" * 40, 12, 1)
    store(cloud.client, record(2, RecordType.FALSE_POSITIVE, mark, created_at=at("2030-01-01")))

    detail, events = history(cloud, settings)

    # 20 days open, 10 of them covered; the new result was never covered.
    assert (detail["state"], detail["cover"], detail["days_left"], detail["count"]) == ("open", None, 20, 2)
    assert events == [("opened", "2030-01-01"), ("false_positive", "2030-01-01"), ("count_exceeded", "2030-01-11")]
    new, events = history(cloud, settings, "b" * 32)
    assert (new["state"], new["days_left"], events) == ("open", 20, [("opened", "2030-01-11")])


@pytest.mark.parametrize(
    ("second_from", "expected"),
    [
        # The other one goes on: nothing is open again until it ends too.
        ("2030-01-08", [("accepted", "2030-01-08"), ("expired", "2030-01-19")]),
        # A gap between them is shown.
        ("2030-01-13", [("expired", "2030-01-11"), ("accepted", "2030-01-13"), ("expired", "2030-01-19")]),
    ],
)
def test_one_exception_that_ends_does_not_open_what_another_covers(
    cloud: Cloud, table: Any, settings: dict[str, str], second_from: str, expected: list[tuple[str, str]]
) -> None:
    seed(cloud.client, WEB, Tool.PIP_AUDIT, found("a", vulnerability(), Severity.HIGH, at("2030-01-01")))
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    short = record(1, RecordType.SOFTWARE, scope, created_at=at("2030-01-02"), last_day=date(2030, 1, 10))
    long = record(2, RecordType.SOFTWARE, scope, created_at=at(second_from), last_day=date(2030, 1, 18))
    store(cloud.client, short, long)

    assert history(cloud, settings)[1][1:] == [("accepted", "2030-01-02"), *expected]


def test_the_lines_of_an_earlier_period_stay_after_a_reopening(
    cloud: Cloud, table: Any, settings: dict[str, str]
) -> None:
    opened, solved, again = at("2030-01-01"), at("2030-01-12"), at("2030-01-15")
    finding = replace(found("a", vulnerability(), Severity.HIGH, opened), status=Status.REOPENED, open_since=again)
    events = [
        (finding, Event(finding.finding_id, type_, ScanOrder(1, run, 1), when, "a" * 40, "1.0"))
        for run, (type_, when) in enumerate(
            [(EventType.OPENED, opened), (EventType.SOLVED, solved), (EventType.REOPENED, again)], 1
        )
    ]
    state = StreamRecord(1, StreamState(ORDER, NOW), None, None, {Severity.HIGH: 1})
    stream = Stream(str(WEB), Tool.PIP_AUDIT)
    DynamoHistory(cloud.client, TABLE).seed(stream, [StoredFinding(finding, ORDER)], events, [], state)
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    store(cloud.client, record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 1, 9)))

    detail, shown = history(cloud, settings)

    assert shown == [
        ("opened", "2030-01-01"),
        ("accepted", "2030-01-06"),
        ("expired", "2030-01-10"),
        ("solved", "2030-01-12"),
        ("reopened", "2030-01-15"),
    ]
    # The deadline is that of the present period: the earlier cover does not count in it.
    assert detail["days_left"] == 30 - 6
