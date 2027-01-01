"""The writes of the exceptions and the marks through the handler (design 2.1, 2.2, 3.1, 4 and 7), over moto."""

import base64
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from tests.backend.test_exceptions_reads import (
    EXCEPTIONS,
    NOW,
    TOOLS,
    WEB,
    at,
    checkov,
    example,
    found,
    leak,
    record,
    seed,
    settings,
    store,
    table,
    vulnerability,
)
from tests.backend.test_findings_api import BUCKET, TABLE, Cloud, cloud
from tests.backend.test_state_api import CLAIMS, Directory, logged, member

from findings_tracker.adapters.change_notice import TopicNotice
from findings_tracker.adapters.exceptions_audit import ExceptionsAudit
from findings_tracker.adapters.exceptions_table import ExceptionsTable, ExceptionsWriter
from findings_tracker.adapters.findings_reader import FindingsReader
from findings_tracker.application.manage_exceptions import Actor, Operation
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.coverage import SoftwareScope
from findings_tracker.domain.exception_record import Action, RecordType, Revision
from findings_tracker.domain.identity import EcrIdentity
from findings_tracker.domain.report import Severity, Tool
from services.exceptions.app import build

__all__ = ["cloud", "settings", "table"]

ORIGIN = "https://findings.example.com"


@dataclass
class Context:
    seconds: list[float] = field(default_factory=lambda: [15.0])

    def get_remaining_time_in_millis(self) -> int:
        return int((self.seconds.pop(0) if len(self.seconds) > 1 else self.seconds[0]) * 1000)


@dataclass
class Notice:
    works: bool = True
    sent: list[str] = field(default_factory=list)

    def send(self, request: str) -> bool:
        self.sent.append(request)
        return self.works


class Audit(ExceptionsAudit):
    """The real one, which can be told to fail."""

    def __init__(self, client: Any, fails: str = "") -> None:
        super().__init__(client, BUCKET)
        self.fails = fails

    def intent(self, operation: Operation) -> None:
        if self.fails == "intent":
            raise StoreUnavailableError
        super().intent(operation)

    def result(self, operation: Operation, result: str) -> None:
        if self.fails == "result":
            raise StoreUnavailableError
        super().result(operation, result)


class Writes:
    """The client of one attempt, whose answer can be lost."""

    def __init__(self, real: Any, applies: bool, rejected: bool = False) -> None:
        self.real, self.applies, self.rejected = real, applies, rejected

    def put_item(self, **request: Any) -> None:
        if self.applies:
            self.real.put_item(**request)
        if self.rejected:
            answer: Any = {"Error": {"Code": "AccessDeniedException"}, "ResponseMetadata": {"HTTPStatusCode": 400}}
            raise ClientError(answer, "PutItem")
        raise ReadTimeoutError(endpoint_url="https://example.com")


@dataclass
class Portal:
    cloud: Cloud
    settings: dict[str, str]
    notice: Notice = field(default_factory=Notice)

    def post(
        self,
        route: str,
        body: object,
        *,
        record_id: str = "",
        headers: dict[str, str] | None = None,
        audit: str = "",
        table: Any = None,
        seconds: tuple[float, ...] = (15.0,),
        user: Directory | None = None,
    ) -> tuple[int, Any]:
        environ = self.settings | {"SITE_ORIGIN": ORIGIN, "ALERTS_TOPIC_ARN": "sample-topic"}
        app = build(
            environ,
            user or Directory(member()),
            FindingsReader(self.cloud.client, TABLE),
            table or ExceptionsWriter(self.cloud.client, EXCEPTIONS, self.cloud.client),
            Audit(self.cloud.s3, audit),
            self.notice,
            lambda: NOW,
        )
        text = body if isinstance(body, str) else json.dumps(body)
        sent = {"content-type": "application/json", "origin": ORIGIN} | (headers or {})
        event = {
            "routeKey": f"POST /api/{route}",
            "requestContext": {"requestId": "request-1", "authorizer": {"jwt": {"claims": CLAIMS}}},
            "headers": sent,
            "pathParameters": {"id": record_id},
            "body": text,
        }
        response = app(event, Context(list(seconds)))
        return response["statusCode"], json.loads(response["body"])

    def records(self) -> list[Any]:
        return ExceptionsTable(self.cloud.client, EXCEPTIONS).all()

    def audited(self) -> list[dict[str, Any]]:
        listed = self.cloud.s3.list_objects_v2(Bucket=BUCKET, Prefix="audit/").get("Contents", [])
        return [json.loads(self.cloud.s3.get_object(Bucket=BUCKET, Key=each["Key"])["Body"].read()) for each in listed]


@pytest.fixture
def portal(cloud: Cloud, table: Any, settings: dict[str, str]) -> Iterator[Portal]:
    library = found("a", vulnerability(), Severity.HIGH, at("2030-01-01", 8), versions=("1.0.0",))
    seed(cloud.client, WEB, Tool.PIP_AUDIT, library)
    seed(cloud.client, WEB, Tool.GITLEAKS, found("b", leak(), Severity.HIGH, at("2030-01-15", 8), line=12))
    storage = found("c", checkov(), Severity.CRITICAL, at("2030-01-11", 8), line=3)
    seed(cloud.client, TOOLS, Tool.CHECKOV, storage, rules=("SC-AWS-S3-002",))
    yield Portal(cloud, settings)


REQUESTS = example("requests")
SOFTWARE = REQUESTS["register_software"]
REASON = SOFTWARE["reason"]


def shaped(body: Any, name: str) -> None:
    """The answer has the fields of the shared example."""
    assert body.keys() == example("writes")[name]["body"].keys()


def test_an_exception_is_reviewed_registered_changed_and_withdrawn(portal: Portal) -> None:
    status, review = portal.post("exceptions/review", SOFTWARE)
    assert (status, review) == (200, example("review"))
    assert portal.records() == [] and portal.audited() == []

    status, entry = portal.post("exceptions", SOFTWARE)
    shaped(entry, "register")
    assert (status, entry["findings_count"], entry["days_left"], entry["notice"]) == (201, 1, 25, "sent")
    assert (entry["created_by"], entry["version"]) == ("sample", "1")

    status, duplicate = portal.post("exceptions", SOFTWARE)
    assert (status, duplicate) == (409, {"code": "duplicate", "id": entry["id"], "last_day": "2030-02-15"})

    status, changed = portal.post("exceptions/{id}/change", REQUESTS["change"], record_id=entry["id"])
    shaped(changed, "change")
    assert (status, changed["version"], changed["last_day"]) == (200, "2", "2030-02-25")

    status, old = portal.post("exceptions/{id}/change", REQUESTS["change"], record_id=entry["id"])
    assert (status, old["code"], old["exception"]["version"]) == (409, "changed", "2")

    status, ended = portal.post("exceptions/{id}/withdraw", REQUESTS["withdraw"], record_id=entry["id"])
    shaped(ended, "withdraw")
    assert (status, ended["state"], ended["findings_count"]) == (200, "withdrawn", 0)
    assert portal.post("exceptions/{id}/withdraw", {"version": "3"}, record_id=entry["id"])[0] == 409

    # A new registration of the same scope takes the next number; three emails and three operations so far.
    assert len(portal.notice.sent) == 3
    assert sorted((each["action"], each.get("result", "-")) for each in portal.audited()) == [
        ("change", "-"),
        ("change", "done"),
        ("register", "-"),
        ("register", "done"),
        ("withdraw", "-"),
        ("withdraw", "done"),
    ]
    assert portal.post("exceptions", SOFTWARE)[0] == 201
    assert sorted(each.key[-4:] for each in portal.records()) == ["0001", "0002"]


def test_a_finding_is_marked_once_and_the_mark_undone(portal: Portal) -> None:
    body = REQUESTS["mark_false_positive"]
    without = {name: value for name, value in body.items() if name != "confirmed_not_real"}
    assert portal.post("marks", without)[1]["fields"] == {"confirmed_not_real": "required"}
    assert portal.post("marks", body | {"mark": "revoked", "finding_id": "c" * 32})[1]["fields"] == {"mark": "format"}
    assert portal.post("marks", body | {"finding_id": "9" * 32})[0] == 404

    status, entry = portal.post("marks", body)
    shaped(entry, "mark")
    assert (status, entry["type"], entry["scope"]["count"], entry["findings_count"]) == (201, "false_positive", 1, 1)

    assert portal.post("marks", body) == (409, {"code": "covered", "id": entry["id"]})
    assert portal.post("marks", REQUESTS["mark_scanned"]) == (409, {"code": "covered", "id": entry["id"]})
    # Marks and exceptions have their own routes.
    assert portal.post("exceptions/{id}/withdraw", {"version": "1"}, record_id=entry["id"])[0] == 404

    status, undone = portal.post("marks/{id}/undo", REQUESTS["undo"], record_id=entry["id"])
    shaped(undone, "undo")
    assert (status, undone["state"]) == (200, "undone")


def test_a_pasted_finding_that_the_portal_does_not_have_can_be_marked(portal: Portal) -> None:
    scanned = REQUESTS["mark_scanned"]
    body = scanned | {"finding": scanned["finding"] | {"file": "other.txt", "count": 2}}

    status, entry = portal.post("marks", body)

    assert (status, entry["scope"]["count"], entry["findings_count"]) == (201, 2, 0)
    extra = body | {"finding": body["finding"] | {"secret": "x"}}
    assert portal.post("marks", extra)[1] == {"code": "not_valid", "fields": {"finding": "format"}}


def test_nothing_of_an_image_is_accepted_or_marked(portal: Portal) -> None:
    ecr = Path(__file__).parents[1] / "data/ecr"
    requests = json.loads((ecr / "requests.json").read_text(encoding="utf-8"))
    errors = json.loads((ecr / "errors.json").read_text(encoding="utf-8"))
    # The same package and vulnerability as the finding of pip-audit.
    image = EcrIdentity("ecr-useast2-demo-shop-api-org", "samplelib", "SAMPLE-2030-0001")
    seed(portal.cloud.client, WEB, Tool.ECR, found("e", image, Severity.HIGH, at("2030-01-15", 8)))
    known = REQUESTS["mark_false_positive"] | {"finding_id": "e" * 32}

    for route, body, refusal in (
        ("marks", known, "mark_image_finding"),
        ("marks", known | {"mark": "revoked"}, "mark_image_finding"),
        ("marks", requests["mark_printed_image_finding"], "mark_printed_image_finding"),
        ("exceptions", requests["register_type_ecr"], "register_type_ecr"),
        ("exceptions/review", requests["register_type_ecr"], "register_type_ecr"),
    ):
        assert portal.post(route, body) == (errors[refusal]["status"], errors[refusal]["body"])
    assert [each["tool"] for each in portal.post("exceptions/review", SOFTWARE)[1]["findings"]] == ["pip-audit"]
    assert portal.records() == [] and portal.audited() == []


def test_a_secret_cannot_be_accepted(portal: Portal) -> None:
    body = REQUESTS["register_checkov"] | {"repository_id": WEB, "rule": "generic-api-key"}

    assert portal.post("exceptions", body)[1]["fields"] == {"rule": "not_in_catalog"}
    assert portal.records() == []


def test_without_the_intent_in_the_audit_nothing_changes(portal: Portal) -> None:
    status, body = portal.post("exceptions", SOFTWARE, audit="intent")

    assert (status, body) == (503, {"code": "unavailable", "reference": "request-1"})
    assert portal.records() == [] and portal.notice.sent == []


@pytest.mark.parametrize(("seconds", "audited"), [((6.9,), 0), ((15.0, 4.9), 2)])
def test_a_write_does_not_start_without_time(portal: Portal, seconds: tuple[float, ...], audited: int) -> None:
    assert portal.post("exceptions", SOFTWARE, seconds=seconds)[0] == 503
    assert portal.records() == [] and len(portal.audited()) == audited


def test_the_answer_stays_true_when_the_result_or_the_email_fails(
    portal: Portal, capsys: pytest.CaptureFixture[str]
) -> None:
    portal.notice.works = False

    status, entry = portal.post("exceptions", SOFTWARE, audit="result")

    assert (status, entry["notice"], len(portal.records())) == (201, "not_sent", 1)
    events = [line["event"] for line in logged(capsys)]
    assert events == ["result_not_written", "email_not_sent", "access"]


@pytest.mark.parametrize(
    ("applies", "readable", "status", "result"),
    # A write that the read does not see yet may still be applied.
    [(True, True, 201, "done"), (False, True, 500, "not_confirmed"), (True, False, 500, "not_confirmed")],
)
def test_a_lost_answer_of_the_write_is_read_back(
    portal: Portal, applies: bool, readable: bool, status: int, result: str, capsys: pytest.CaptureFixture[str]
) -> None:
    class Table(ExceptionsWriter):
        def find(self, key: str) -> Any:
            if not readable:
                raise StoreUnavailableError
            return super().find(key)

    lost = Table(portal.cloud.client, EXCEPTIONS, Writes(portal.cloud.client, applies))

    assert portal.post("exceptions", SOFTWARE, table=lost)[0] == status
    assert [each["result"] for each in portal.audited() if "result" in each] == [result]
    assert ("not_confirmed" in [line["event"] for line in logged(capsys)]) == (status == 500)


def test_a_write_that_the_database_rejected_changed_nothing(portal: Portal) -> None:
    rejected = Writes(portal.cloud.client, applies=False, rejected=True)
    table = ExceptionsWriter(portal.cloud.client, EXCEPTIONS, rejected)

    assert portal.post("exceptions", SOFTWARE, table=table)[0] == 503
    assert [each["result"] for each in portal.audited() if "result" in each] == ["refused"]
    assert portal.notice.sent == []


def test_the_alarm_counts_every_failure_that_the_writer_logs() -> None:
    root = Path(__file__).parents[2]
    backend = root / "src/backend"
    sources = ("findings_tracker/application/manage_exceptions.py", "findings_tracker/adapters/write_api.py")
    text = "".join((backend / name).read_text() for name in (*sources, "services/exceptions/app.py"))
    # A wrong configuration answers 503, which the alarm of the errors of the portal counts.
    events = set(re.findall(r'(?:_report|log\.error)\(\s*"(\w+)"', text)) - {"configuration_error"}
    template = (root / "templates/portal.yaml").read_text()
    pattern = template.split("ExceptionsFailureFilter:")[1].split("MetricTransformations")[0]

    assert events == {"result_not_written", "email_not_sent", "not_confirmed", "unhandled_error"}
    assert all(f'$.event = "{event}"' in pattern for event in events)


def test_of_two_changes_at_once_one_wins(portal: Portal) -> None:
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    shown = record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 2, 1))
    later = Revision(at("2030-01-20"), Action.CHANGE, date(2030, 3, 1))
    winner = record(
        1, RecordType.SOFTWARE, scope, last_day=date(2030, 3, 1), version=2, changes=(*shown.changes, later)
    )
    store(portal.cloud.client, winner)

    class Behind(ExceptionsWriter):
        """Read before the other one wrote."""

        def all(self) -> list[Any]:
            return [shown]

    behind = Behind(portal.cloud.client, EXCEPTIONS, portal.cloud.client)
    status, body = portal.post("exceptions/{id}/change", REQUESTS["change"], record_id=shown.id, table=behind)

    assert (status, body["code"], body["exception"]["version"], body["exception"]["last_day"]) == (
        409,
        "changed",
        "2",
        "2030-03-01",
    )
    assert portal.records() == [winner] and portal.notice.sent == []


def test_two_registrations_at_once_leave_one(portal: Portal) -> None:
    entry = portal.post("exceptions", SOFTWARE)[1]

    class Behind(ExceptionsWriter):
        reads = 0

        def all(self) -> list[Any]:
            self.reads += 1
            return [] if self.reads == 1 else super().all()

    behind = Behind(portal.cloud.client, EXCEPTIONS, portal.cloud.client)
    status, body = portal.post("exceptions", SOFTWARE, table=behind)

    assert (status, body["code"], body["id"], len(portal.records())) == (409, "duplicate", entry["id"], 1)


def test_a_full_history_takes_no_more_changes_but_can_be_withdrawn(portal: Portal) -> None:
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-2030-0001"}))
    changes = tuple(Revision(at("2030-01-06"), Action.CHANGE, date(2030, 2, 1)) for _ in range(100))
    full = record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 2, 1), changes=changes)
    store(portal.cloud.client, full)
    body = {"version": "1", "last_day": (NOW.date() + timedelta(days=180)).isoformat(), "reason": REASON}

    assert portal.post("exceptions/{id}/change", body, record_id=full.id)[1]["fields"] == {"changes": "too_many"}
    assert portal.post("exceptions/{id}/withdraw", {"version": "1"}, record_id=full.id)[0] == 200


@pytest.mark.parametrize(
    ("body", "headers", "status"),
    [
        (SOFTWARE, {"origin": "https://other.example.com"}, 403),
        (SOFTWARE, {"content-type": "text/plain"}, 415),
        (SOFTWARE, {"transfer-encoding": "chunked"}, 400),
        ("not json", {}, 400),
        ("[]", {}, 400),
        ("", {}, 400),
        (json.dumps(SOFTWARE).ljust(8193), {}, 413),
        (json.dumps(SOFTWARE).ljust(8192), {}, 201),
    ],
)
def test_what_a_write_request_must_be(portal: Portal, body: object, headers: dict[str, str], status: int) -> None:
    assert portal.post("exceptions", body, headers=headers)[0] == status


def test_only_secops_writes_and_no_log_says_what(portal: Portal, capsys: pytest.CaptureFixture[str]) -> None:
    removed = Directory(member(member=False))
    assert portal.post("exceptions", SOFTWARE, user=removed) == (403, {"code": "forbidden"})
    entry = portal.post("exceptions", SOFTWARE)[1]
    portal.post("exceptions", SOFTWARE | {"reason": "secretive words"})

    output = capsys.readouterr().out

    assert entry["id"] in output
    for hidden in (REASON, "secretive", "samplelib", "SAMPLE-2030", "demo-web", "sample.user", base64.b64encode(b"x")):
        assert str(hidden) not in output


class Failing:
    """A client that fails the first `times` calls."""

    def __init__(self, times: int, code: str = "InternalError") -> None:
        self.times, self.code, self.calls = times, code, 0

    def _call(self, **request: Any) -> None:
        self.calls += 1
        if self.calls <= self.times:
            raise ClientError({"Error": {"Code": self.code}}, "Sample")

    publish = put_object = _call


@pytest.mark.parametrize(("times", "sent"), [(1, True), (2, False)])
def test_the_email_is_tried_twice(times: int, sent: bool) -> None:
    client = Failing(times)

    assert (TopicNotice(client, "sample-topic").send("request-1"), client.calls) == (sent, 2)


@pytest.mark.parametrize(
    ("times", "code", "written"),
    # An object that is there already was written by the first attempt.
    [(1, "InternalError", True), (2, "InternalError", False), (1, "PreconditionFailed", True)],
)
def test_an_audit_object_is_written_once_and_tried_twice(times: int, code: str, written: bool) -> None:
    scope = SoftwareScope("samplelib", frozenset({"SAMPLE-1"}))
    new = record(1, RecordType.SOFTWARE, scope, last_day=date(2030, 2, 1))
    operation = Operation("one", Action.REGISTER, NOW, Actor("opaque", "sample", "request-1"), None, new)
    audit = ExceptionsAudit(Failing(times, code), BUCKET)

    if written:
        audit.intent(operation)
    else:
        with pytest.raises(StoreUnavailableError):
            audit.intent(operation)
