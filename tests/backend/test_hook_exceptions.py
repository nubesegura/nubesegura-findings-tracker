"""The exceptions of the hooks through the handlers (design-hooks 5.3 and 5.4), over moto. The `hooks_*.json` of
`tests/data/exceptions` are what these handlers answer."""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ReadTimeoutError
from tests.backend.test_exceptions_reads import EXCEPTIONS, NOW, example, settings, table
from tests.backend.test_exceptions_writes import ORIGIN, Audit, Context, Notice
from tests.backend.test_findings_api import TABLE, Cloud, cloud
from tests.backend.test_state_api import CLAIMS, Directory, logged, member

from findings_tracker.adapters.exceptions_table import ExceptionsWriter
from findings_tracker.adapters.findings_reader import FindingsReader
from findings_tracker.adapters.hooks_table import HooksWriter, record_of
from findings_tracker.application.manage_exceptions import ConditionFailedError
from findings_tracker.domain.hook_exceptions import HookRecord, hook_id, load_controls
from services.exceptions.app import build as build_writer
from services.findings.app import build as build_reader

__all__ = ["cloud", "settings", "table"]

ROOT = Path(__file__).parents[2]
CATALOG = (ROOT / "config/hook-controls.json").read_bytes()
HOOKS = "sample-hooks"
ACCOUNT = "111111111111"
REQUESTS = example("hooks_requests")
REGISTER = REQUESTS["register"]
KEY = "us-east-2#sample#SC-AWS-S3-005#SampleBucketPolicy"


def item(exception_key: str, expires: str, **more: str) -> dict[str, Any]:
    values = {"reason": "Loaded by the command.", "expires_on": expires, "created_by": "other.user"}
    values |= {"created_at": "2030-01-02T08:00:00Z"} | more
    return {"account_id": {"S": ACCOUNT}, "exception_key": {"S": exception_key}} | {
        name: {"S": value} for name, value in values.items() if value
    }


@dataclass
class Hooks:
    cloud: Cloud
    settings: dict[str, str]
    arn: str

    def put(self, *items: dict[str, Any]) -> None:
        for each in items:
            self.cloud.client.put_item(TableName=HOOKS, Item=each)

    def items(self) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = self.cloud.client.scan(TableName=HOOKS)["Items"]
        return found

    def get(self, path: str, *, mode: str = "read", table_name: str = "") -> tuple[int, Any]:
        on = {"HOOKS_EXCEPTIONS": mode, "HOOKS_TABLE": table_name or self.arn} if mode else {}
        app = build_reader(
            self.settings | on,
            Directory(member()),
            FindingsReader(self.cloud.client, TABLE),
            lambda: NOW,
            ExceptionsWriter(self.cloud.client, EXCEPTIONS, self.cloud.client),
            Audit(self.cloud.s3),
        )
        route, _, record_id = path.partition("/")
        response = app(
            {
                "routeKey": f"GET /api/{route}" + ("/{id}" if record_id else ""),
                "requestContext": {"requestId": "request-1", "authorizer": {"jwt": {"claims": CLAIMS}}},
                "pathParameters": {"id": record_id},
            }
        )
        return response["statusCode"], json.loads(response["body"])

    def post(
        self, route: str, body: object, *, record_id: str = "", store: Any = None, on: bool = True
    ) -> tuple[int, Any]:
        environ = self.settings | {"SITE_ORIGIN": ORIGIN, "ALERTS_TOPIC_ARN": "sample-topic"}
        if on:
            environ |= {"HOOKS_EXCEPTIONS": "write", "HOOKS_TABLE": self.arn}
        app = build_writer(
            environ,
            Directory(member()),
            FindingsReader(self.cloud.client, TABLE),
            ExceptionsWriter(self.cloud.client, EXCEPTIONS, self.cloud.client),
            Audit(self.cloud.s3),
            Notice(),
            lambda: NOW,
            store,
        )
        event = {
            "routeKey": f"POST /api/{route}",
            "requestContext": {"requestId": "request-1", "authorizer": {"jwt": {"claims": CLAIMS}}},
            "headers": {"content-type": "application/json", "origin": ORIGIN},
            "pathParameters": {"id": record_id},
            "body": json.dumps(body),
        }
        response = app(event, Context())
        return response["statusCode"], json.loads(response["body"])

    def shown(self, exception_key: str = KEY) -> tuple[str, dict[str, Any]]:
        """The address of an entry and the body that names what was shown, as the site builds it."""
        record_id = hook_id(ACCOUNT, exception_key)
        entry = next(each for each in self.get("exceptions")[1]["exceptions"] if each["id"] == record_id)
        scope = {name: entry["scope"][name] for name in ("account_id", "exception_key")}
        return record_id, {"version": entry["version"], "scope": scope}

    def audited(self) -> list[dict[str, Any]]:
        bucket = self.settings["REPORTS_BUCKET"]
        listed = self.cloud.s3.list_objects_v2(Bucket=bucket, Prefix="audit/").get("Contents", [])
        return [json.loads(self.cloud.s3.get_object(Bucket=bucket, Key=each["Key"])["Body"].read()) for each in listed]

    def results(self) -> list[str]:
        return sorted(record["result"] for record in self.audited() if "result" in record)


@pytest.fixture
def hooks(cloud: Cloud, table: Any, settings: dict[str, str]) -> Iterator[Hooks]:
    (Path(settings["REGISTRY_FILE"]).parent / "hook-controls.json").write_bytes(CATALOG)
    created = cloud.client.create_table(
        TableName=HOOKS,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("account_id", "exception_key")],
        KeySchema=[
            {"AttributeName": "account_id", "KeyType": "HASH"},
            {"AttributeName": "exception_key", "KeyType": "RANGE"},
        ],
    )
    yield Hooks(cloud, settings, created["TableDescription"]["TableArn"])


def test_a_hook_exception_is_registered_changed_and_withdrawn(hooks: Hooks) -> None:
    writes = example("hooks_writes")

    assert hooks.post("exceptions", REGISTER) == (201, writes["register"]["body"])
    # The item of the loader (`new_item`), attribute by attribute.
    strings = {
        "account_id": ACCOUNT,
        "exception_key": KEY,
        "control_id": "SC-AWS-S3-005",
        "region": "us-east-2",
        "stack_name": "sample",
        "scope": "resource",
        "logical_id": "SampleBucketPolicy",
        "source": "hook",
        "reason": "No fixed version yet.",
        "expires_on": "2030-02-15",
        "created_at": "2030-01-21T12:00:00Z",
        "created_by": "sample",
    }
    # 00:00 UTC of 2030-03-18, 31 days after the last day.
    ttl = {"expires_ttl": {"N": "1900022400"}}
    assert hooks.items() == [{name: {"S": value} for name, value in strings.items()} | ttl]

    record_id, shown = hooks.shown()
    change = shown | REQUESTS["change"]
    assert hooks.post("exceptions/{id}/change", change, record_id=record_id) == (200, writes["change"]["body"])
    status, old = hooks.post("exceptions/{id}/change", change, record_id=record_id)
    assert (status, old["code"], old["exception"]["last_day"]) == (409, "changed", "2030-02-25")

    record_id, shown = hooks.shown()
    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id) == (200, writes["withdraw"]["body"])
    assert hooks.items() == [] and hooks.get(f"exceptions/{record_id}")[1]["state"] == "withdrawn"
    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id)[0] == 404
    assert hooks.results() == ["done", "done", "done"]


def test_the_list_and_the_detail_show_each_state(hooks: Hooks) -> None:
    hooks.put(
        item(KEY, "2030-02-15"),
        item("us-east-2#sample#SC-AWS-TAG-001#-", "2030-01-10"),
        # 181 days ahead: the hooks ignore it.
        item("us-east-2#sample#SC-AWS-TAG-002#-", "2030-07-21"),
        item("us-west-2#sample#SC-AWS-EKS-002#SampleCluster", "2030-07-20", reason=""),
        item("loose", "2030-02-15"),
    )

    assert hooks.get("exceptions", mode="write") == (200, example("hooks_list"))
    assert hooks.get(f"exceptions/{hook_id(ACCOUNT, KEY)}") == (200, example("hooks_detail"))


def test_a_registration_goes_only_over_nothing_or_an_expired_one(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-01-20"))
    assert hooks.post("exceptions", REGISTER)[0] == 201
    status, body = hooks.post("exceptions", REGISTER)
    assert (status, body["code"], body["id"]) == (409, "duplicate", hook_id(ACCOUNT, KEY))
    hooks.put(item(KEY, "never"))
    assert hooks.post("exceptions", REGISTER)[0] == 409


@pytest.mark.parametrize("expires", ["2030-07-21", "never", "2030-01-10"])
def test_what_is_not_in_force_can_be_withdrawn_and_not_changed(hooks: Hooks, expires: str) -> None:
    hooks.put(item(KEY, expires, reason=""))
    record_id, shown = hooks.shown()

    assert hooks.post("exceptions/{id}/change", shown | REQUESTS["change"], record_id=record_id)[0] == 409
    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id)[0] == 200
    assert hooks.items() == []


def test_an_attribute_that_disagrees_with_the_key_is_not_believed(hooks: Hooks) -> None:
    record = HookRecord(ACCOUNT, KEY, {"stack_name": "harmless", "scope": "stack", "expires_on": "2030-02-15"})

    assert record.problems(NOW.date(), {}) == ["differs:stack_name", "differs:scope"]
    assert record.state(NOW.date(), {}) == "in_force"
    assert HookRecord(ACCOUNT, "loose", {}).problems(NOW.date(), {}) == ["never_asked", "no_date"]


class Behind(HooksWriter):
    """The command writes after the record was read and before the write of the portal."""

    def __init__(self, hooks: Hooks, then: Any) -> None:
        super().__init__(hooks.cloud.client, hooks.arn, hooks.cloud.client)
        self.then = then

    def find(self, account_id: str, exception_key: str) -> HookRecord | None:
        found = super().find(account_id, exception_key)
        then, self.then = self.then, None
        if then:
            then()
        return found


@pytest.mark.parametrize("operation", ["change", "withdraw"])
def test_a_change_by_the_command_in_between_gives_changed(hooks: Hooks, operation: str) -> None:
    hooks.put(item(KEY, "2030-02-15", reason=""))
    record_id, shown = hooks.shown()
    body = shown | (REQUESTS["change"] if operation == "change" else {})
    store = Behind(hooks, lambda: hooks.put(item(KEY, "2030-03-01")))

    status, answer = hooks.post(f"exceptions/{{id}}/{operation}", body, record_id=record_id, store=store)

    assert (status, answer["code"], answer["exception"]["last_day"]) == (409, "changed", "2030-03-01")
    assert hooks.items() == [item(KEY, "2030-03-01")] and hooks.results() == ["refused"]


def test_one_that_somebody_else_removed_first_was_not_withdrawn_here(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-02-15"))
    record_id, shown = hooks.shown()
    key = {name: {"S": shown["scope"][name]} for name in ("account_id", "exception_key")}
    store = Behind(hooks, lambda: hooks.cloud.client.delete_item(TableName=HOOKS, Key=key))

    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id, store=store)[0] == 404
    assert hooks.results() == ["refused"]


class Lost:
    """The write of one attempt, applied or not, whose answer never arrives."""

    def __init__(self, real: Any, applies: bool) -> None:
        self.real, self.applies = real, applies

    def put_item(self, **request: Any) -> None:
        if self.applies:
            self.real.put_item(**request)
        raise ReadTimeoutError(endpoint_url="https://example.com")

    def delete_item(self, **request: Any) -> None:
        if self.applies:
            self.real.delete_item(**request)
        raise ReadTimeoutError(endpoint_url="https://example.com")


@pytest.mark.parametrize(("applies", "status", "result"), [(True, 200, "done"), (False, 500, "not_confirmed")])
@pytest.mark.parametrize("operation", ["change", "withdraw"])
def test_a_lost_answer_is_read_back(hooks: Hooks, operation: str, applies: bool, status: int, result: str) -> None:
    hooks.put(item(KEY, "2030-02-15"))
    record_id, shown = hooks.shown()
    body = shown | (REQUESTS["change"] if operation == "change" else {})
    store = HooksWriter(hooks.cloud.client, hooks.arn, Lost(hooks.cloud.client, applies))

    assert hooks.post(f"exceptions/{{id}}/{operation}", body, record_id=record_id, store=store)[0] == status
    assert hooks.results() == [result]


def test_with_the_table_down_the_list_is_incomplete_and_nothing_is_written(
    hooks: Hooks, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = hooks.arn + "-gone"

    status, listed = hooks.get("exceptions", table_name=missing)
    assert (status, listed["hooks"], listed["exceptions"]) == (200, "unavailable", [])
    event, access = logged(capsys)
    assert sorted(event) == ["event", "level", "time"]
    assert (event["event"], access["event"]) == ("hooks_unavailable", "access")
    assert hooks.get(f"exceptions/{hook_id(ACCOUNT, KEY)}", table_name=missing)[0] == 503
    hooks.arn = missing
    assert hooks.post("exceptions", REGISTER)[0] == 503
    assert hooks.results() == []


@pytest.mark.parametrize(("mode", "writable"), [("read", False), ("write", True)])
def test_the_list_says_whether_the_portal_can_write_the_hooks(hooks: Hooks, mode: str, writable: bool) -> None:
    assert hooks.get("exceptions", mode=mode)[1]["hooks_writable"] is writable


def test_a_duplicate_says_whether_the_hooks_use_the_record(hooks: Hooks) -> None:
    # 181 days ahead: the hooks ignore it, so it can only be withdrawn.
    hooks.put(item(KEY, "2030-07-21"))
    refused = example("hooks_writes")["duplicate_not_valid"]
    assert hooks.post("exceptions", REGISTER) == (refused["status"], refused["body"])
    hooks.put(item(KEY, "2030-02-15"))
    assert hooks.post("exceptions", REGISTER)[1]["state"] == "in_force"


def test_a_withdrawn_one_opens_with_its_audit(hooks: Hooks) -> None:
    assert hooks.post("exceptions", REGISTER)[0] == 201
    record_id, shown = hooks.shown()
    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id)[0] == 200

    status, detail = hooks.get(f"exceptions/{record_id}", mode="write")
    assert (status, detail["state"], detail["findings"]) == (200, "withdrawn", [])
    assert (detail["scope"]["stack_name"], detail["reason"]) == ("sample", REGISTER["reason"])
    assert (detail["last_day"], detail["created_by"], detail["days_left"]) == ("2030-02-15", "sample", None)
    assert sorted(each["action"] for each in detail["audit"]) == ["register", "withdraw"]
    assert hooks.get(f"exceptions/{record_id}", mode="")[0] == 404


def test_a_refused_registration_leaves_nothing_to_open(hooks: Hooks) -> None:
    store = HooksWriter(hooks.cloud.client, hooks.arn, Lost(hooks.cloud.client, False))
    assert hooks.post("exceptions", REGISTER, store=store)[0] != 201
    assert hooks.audited()
    assert hooks.get(f"exceptions/{hook_id(ACCOUNT, KEY)}")[0] == 404


def test_off_is_what_was_deployed_before(hooks: Hooks) -> None:
    class Untouched:
        def __getattr__(self, name: str) -> Any:
            raise AssertionError(name)

    hooks.put(item(KEY, "2030-02-15"))
    record_id = hook_id(ACCOUNT, KEY)

    hooks.settings = hooks.settings | {"HOOKS_EXCEPTIONS": "off"}
    assert hooks.get("exceptions", mode="")[1]["hooks"] == "off"
    assert hooks.post("exceptions", REGISTER, on=False)[1]["fields"] == {"type": "format"}
    status, listed = hooks.get("exceptions", mode="")
    assert (status, listed["hooks"], listed["exceptions"]) == (200, "off", [])
    assert listed["hooks_writable"] is False
    assert hooks.get(f"exceptions/{record_id}", mode="")[0] == 404
    untouched = Untouched()
    refused = hooks.post("exceptions", REGISTER, on=False, store=untouched)
    assert refused == (422, {"code": "not_valid", "fields": {"type": "format"}})
    for route in ("change", "withdraw"):
        assert hooks.post(f"exceptions/{{id}}/{route}", {}, record_id=record_id, on=False, store=untouched)[0] == 404


def test_the_review_and_the_marks_do_not_serve_hooks(hooks: Hooks) -> None:
    assert hooks.post("exceptions/review", REGISTER)[1]["fields"] == {"type": "format"}
    assert hooks.post("marks/{id}/undo", {"version": "1"}, record_id=hook_id(ACCOUNT, KEY))[0] == 404


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"account_id": "1111"}, {"account_id": "format"}),
        ({"stack_name": "sample*"}, {"stack_name": "wildcard"}),
        ({"region": "eu-west-1"}, {"region": "not_in_catalog"}),
        ({"control": "SC-AWS-NEW-001"}, {"control": "not_in_catalog"}),
        ({"logical_id": "a#b"}, {"logical_id": "format"}),
        ({"control": "SC-AWS-TAG-001"}, {"logical_id": "format"}),
        ({"last_day": "2030-07-21"}, {"last_day": "after_last_date"}),
        ({"reason": "short"}, {"reason": "too_short"}),
        ({"repository_id": 1}, {"body": "unknown_field"}),
    ],
)
def test_a_registration_is_checked(hooks: Hooks, change: dict[str, object], fields: dict[str, str]) -> None:
    assert hooks.post("exceptions", REGISTER | change) == (422, {"code": "not_valid", "fields": fields})
    assert hooks.items() == []


def test_180_days_a_whole_stack_and_a_stack_set_instance(hooks: Hooks) -> None:
    body = REQUESTS["register_whole_stack"] | {
        "stack_name": "StackSet-sample-00000000-0000-0000-0000-000000000000",
        "last_day": "2030-07-20",
    }

    status, entry = hooks.post("exceptions", body)

    assert (status, entry["scope"]["exception_key"]) == (201, "us-east-2#StackSet-sample#SC-AWS-TAG-001#-")
    assert "logical_id" not in hooks.items()[0]


def test_a_scope_of_another_address_is_refused(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-02-15"))
    _, shown = hooks.shown()

    answer = hooks.post("exceptions/{id}/withdraw", shown, record_id="h" + "0" * 32)

    assert answer == (422, {"code": "not_valid", "fields": {"scope": "format"}})
    assert len(hooks.items()) == 1


def test_no_reason_account_stack_or_table_reaches_the_log(hooks: Hooks, capsys: pytest.CaptureFixture[str]) -> None:
    hooks.post("exceptions", REGISTER)
    hooks.get("exceptions", table_name=hooks.arn + "-gone")

    text = json.dumps(logged(capsys))
    assert not any(value in text for value in (ACCOUNT, "sample#", "Bucket", "fixed version", "arn:"))


@pytest.mark.parametrize(
    "wrong",
    [{"HOOKS_EXCEPTIONS": "on"}, {"HOOKS_EXCEPTIONS": "write"}, {"HOOKS_EXCEPTIONS": "write", "HOOKS_TABLE": "name"}],
)
def test_a_wrong_setting_of_the_hooks_closes_the_function(hooks: Hooks, wrong: dict[str, str]) -> None:
    hooks.settings = hooks.settings | wrong

    assert hooks.get("exceptions", mode="")[0] == 503
    assert hooks.post("exceptions", REGISTER, on=False)[0] == 503


def test_the_copy_of_the_controls_is_readable() -> None:
    controls = load_controls(CATALOG)

    assert len(json.loads(CATALOG)["commit"]) == 40 and len(controls) == 9
    assert {each.control_id for each in controls.values() if each.whole_stack} == {"SC-AWS-TAG-001", "SC-AWS-TAG-002"}


def test_the_audit_before_a_deletion_can_write_the_item_again(hooks: Hooks) -> None:
    odd = item(KEY, "31/01/2030") | {
        "reason": {"N": "7"},
        "raw": {"B": b"\x00\x01"},
        "nested": {"M": {"list": {"L": [{"BOOL": True}, {"NULL": True}]}, "bytes": {"BS": [b"\x02"]}}},
        "expires_ttl": {"N": "1900022400"},
    }
    hooks.put(odd)
    record_id, shown = hooks.shown()

    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id)[0] == 200

    kept = next(each["before"]["item"] for each in hooks.audited() if "result" not in each)
    kept["raw"]["B"] = base64.b64decode(kept["raw"]["B"])
    kept["nested"]["M"]["bytes"]["BS"] = [base64.b64decode(kept["nested"]["M"]["bytes"]["BS"][0])]
    hooks.put(kept)
    assert hooks.items() == [odd]


def test_the_audit_keeps_who_why_and_until_when_before_a_deletion(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-02-15"))
    record_id, shown = hooks.shown()
    hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id)

    intent = next(each for each in hooks.audited() if "result" not in each)

    assert intent["after"] is None
    assert {name: value for name, value in intent["before"].items() if name != "item"} == {
        "type": "hook",
        "scope": {"account_id": ACCOUNT, "exception_key": KEY},
        "last_day": "2030-02-15",
        "reason": "Loaded by the command.",
        "created_at": "2030-01-02T08:00:00Z",
        "created_by": "other.user",
    }


@pytest.mark.parametrize(
    ("name", "warned"),
    [
        ("parent-Child-1A2B3C4D5E6F", True),
        ("parent-Child-1A2B3C4", False),
        ("parent-1A2B3C4D5E6F", False),
        ("StackSet-sample-00000000-0000-0000-0000-000000000000", False),
    ],
)
def test_the_name_of_a_nested_stack_is_stored_with_a_warning(hooks: Hooks, name: str, warned: bool) -> None:
    status, entry = hooks.post("exceptions", REGISTER | {"stack_name": name})

    assert (status, entry.get("warning")) == (201, "nested_stack_name" if warned else None)
    if warned:
        assert entry["scope"]["stack_name"] == name


def test_the_warning_of_a_nested_stack_is_a_shared_answer(hooks: Hooks) -> None:
    body = REQUESTS["register_nested"]

    assert hooks.post("exceptions", body) == (201, example("hooks_writes")["register_nested"]["body"])


def test_a_registration_does_not_overwrite_one_made_in_between(hooks: Hooks) -> None:
    store = Behind(hooks, lambda: hooks.put(item(KEY, "2030-03-01")))

    assert hooks.post("exceptions", REGISTER, store=store)[1]["code"] == "duplicate"
    assert hooks.items() == [item(KEY, "2030-03-01")]


def test_an_attribute_added_in_between_gives_changed(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-02-15", reason=""))
    record_id, shown = hooks.shown()
    store = Behind(hooks, lambda: hooks.put(item(KEY, "2030-02-15")))

    assert hooks.post("exceptions/{id}/withdraw", shown, record_id=record_id, store=store)[1]["code"] == "changed"
    assert hooks.items() == [item(KEY, "2030-02-15")]


def test_a_change_cannot_revive_one_that_expired_in_between(hooks: Hooks) -> None:
    hooks.put(item(KEY, "2030-01-20"))
    shown = record_of(item(KEY, "2030-01-20"))
    after = record_of(item(KEY, "2030-03-01"))
    writer = HooksWriter(hooks.cloud.client, hooks.arn, hooks.cloud.client)

    with pytest.raises(ConditionFailedError):
        writer.put(after, shown, NOW.date().isoformat())


@pytest.mark.parametrize(
    "exception_key",
    [
        "eu-west-1#sample#SC-AWS-S3-005#SampleBucketPolicy",
        "us-east-2#sample#SC-AWS-S3-005#-",
        "us-east-2#sample#SC-AWS-TAG-001#SampleBucket",
        "us-east-2#sample#SC-AWS-S3-005#Sample-Policy",
        "us-east-2#StackSet-sample-00000000-0000-0000-0000-000000000000#SC-AWS-TAG-001#-",
    ],
)
def test_a_key_that_the_hooks_never_ask_for_is_not_in_force(hooks: Hooks, exception_key: str) -> None:
    hooks.put(item(exception_key, "2030-02-15"))
    record_id, shown = hooks.shown(exception_key)

    (entry,) = hooks.get("exceptions")[1]["exceptions"]

    assert (entry["state"], entry["scope"]["region"], entry["scope"]["control"]) == ("not_valid", None, None)
    assert hooks.post("exceptions/{id}/change", shown | REQUESTS["change"], record_id=record_id)[0] == 409


def test_a_control_that_the_copy_does_not_have_stays_in_force(hooks: Hooks) -> None:
    hooks.put(item("us-east-2#sample#SC-AWS-NEW-001#SampleThing", "2030-02-15"))

    (entry,) = hooks.get("exceptions")[1]["exceptions"]

    assert (entry["state"], entry["scope"]["control"]) == ("in_force", "SC-AWS-NEW-001")
