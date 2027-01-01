"""The routes of the Security Hub source, over the table of moto (design of spec 006, section 7, checks 5 to 8). The
table is filled from the examples of the contract, so the answers have to be theirs."""

import json
from collections.abc import Iterator, Mapping
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from tests.backend.test_findings_api import event
from tests.backend.test_state_api import CLAIMS, ENVIRON, Directory, NoExceptions, logged, member

from findings_tracker.adapters.sechub_table import DynamoSechub
from findings_tracker.application import read_failures
from findings_tracker.application.collect_sechub import Write
from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import Listed, ReceivedScan
from findings_tracker.domain.sechub_accounts import Account
from findings_tracker.domain.sechub_report import Reason, SechubSeverity
from findings_tracker.domain.sechub_rules import (
    Cause,
    Change,
    Event,
    EventType,
    FailedReading,
    Finding,
    Identity,
    SourceState,
    Status,
)
from services.findings.app import build

EXAMPLES = Path(__file__).parents[1] / "data/sechub"
NOW = datetime(2030, 1, 21, 12, tzinfo=UTC)
TABLE = "sample-sechub"
MARK = datetime(2030, 1, 21, 11, tzinfo=UTC)
SETTINGS = ENVIRON | {"SECHUB_TABLE": TABLE, "REPORTS_BUCKET": "sample-bucket"}
# Invented numbers that all end as the examples say; by the first character of the `ref`.
ACCOUNT_IDS = {letter: f"0000000{n}0000" for n, letter in enumerate("abcde", 1)}
REFS = {letter: letter * 32 for letter in "abcde"}
NAMES = {"a": "demo-prod", "b": None, "c": "demo-new", "d": "demo-logs", "e": "demo-data"}
NOT_EVALUATED = {"a": 26, "b": 0, "c": 2, "d": 1, "e": 3}


def example(name: str) -> Any:
    return json.loads((EXAMPLES / f"{name}.json").read_text())


def when(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def at(day: str, hour: str = "11:00") -> datetime:
    return datetime.fromisoformat(f"{day}T{hour}:00+00:00")


def paused(history: list[dict[str, Any]]) -> int:
    days, since = 0, date.min
    for each in history:
        if each["type"] == "suppressed":
            since = date.fromisoformat(each["at"][:10])
        elif each["type"] == "suppression_ended":
            days += (date.fromisoformat(each["at"][:10]) - since).days
    return days


def stored(shown: Mapping[str, Any]) -> tuple[Finding, tuple[Event, ...]]:
    """The finding and the events behind one failure of the examples."""
    letter = shown["account"]["ref"][0]
    identity = Identity(ACCOUNT_IDS[letter], shown["region"], shown["control"], shown["finding_id"])
    history = shown.get("history") or [
        {"type": "opened", "at": shown["open_since"], "run_id": "20300120T110000Z-0a1b2c3d", "cause": None}
    ]
    keeps_last = shown["state"] == "solved" or shown["not_evaluated_since"]
    finding = Finding(
        finding_id=shown["finding_id"],
        identity=identity,
        status=Status(shown["state"]),
        severity=SechubSeverity(shown["severity"]),
        title=shown["title"],
        account_name=shown["account"]["name"] or ACCOUNT_IDS[letter],
        resource_id=shown["resource"],
        resource_type=shown["resource_type"],
        repo_name=shown["repo_name"],
        remediation_url=shown["remediation_url"],
        first_seen=datetime.fromisoformat(shown["first_seen"]),
        opened_at=datetime.fromisoformat(shown["opened_at"]),
        open_since=datetime.fromisoformat(shown["open_since"]),
        written_by=history[-1]["run_id"],
        paused=paused(history),
        suppressed_since=when(shown.get("suppressed_since")),
        not_evaluated_since=when(shown["not_evaluated_since"]),
        solved_at=when(shown["solved_at"]),
        last_seen=when(shown["last_seen"]) if keeps_last else None,
    )
    events = tuple(
        Event(
            finding.finding_id,
            identity,
            EventType(each["type"]),
            datetime.fromisoformat(each["at"]),
            each["run_id"],
            number,
            Cause(each["cause"]) if each["cause"] else None,
        )
        for number, each in enumerate(history, 1)
    )
    return finding, events


def seven() -> list[tuple[Finding, tuple[Event, ...]]]:
    """Every failure of the examples; the fourth has no detail file."""
    details = [example(path.stem) for path in sorted(EXAMPLES.glob("failure_*.json"))]
    fourth = example("failures")["failures"][3]
    return [stored(each) for each in (*details, fourth)]


def accounts(mark: str = "2030-01-21", letters: str = "abcde") -> list[Account]:
    return [
        Account(
            ACCOUNT_IDS[letter],
            NAMES[letter] or ACCOUNT_IDS[letter],
            REFS[letter],
            at("2030-01-15" if letter == "c" else mark),
            NOT_EVALUATED[letter],
        )
        for letter in letters
    ]


class Cloud:
    def __init__(self, client: Any) -> None:
        self.client = client
        self.store = DynamoSechub(client, TABLE)
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in ("PK", "SK")],
            KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
        )

    def seed(
        self,
        findings: list[tuple[Finding, tuple[Event, ...]]],
        known: list[Account],
        mark: datetime | None = MARK,
        failure: FailedReading | None = None,
    ) -> None:
        self.store.save_source(SourceState(version=1))
        self.store.write_findings(1, [Write(Change(finding, None, events), None) for finding, events in findings])
        run_id = f"{mark:%Y%m%dT%H%M%SZ}-0a1b2c3d" if mark else None
        self.store.close(SourceState(2, None, run_id, mark, failure), known)

    def get(
        self,
        path: str,
        query: dict[str, str] | None = None,
        *,
        client: Any = None,
        claims: dict[str, str] = CLAIMS,
        settings: Mapping[str, str] = SETTINGS,
        directory: Directory | None = None,
        **parameters: str,
    ) -> tuple[int, Any]:
        store = None if client is None else DynamoSechub(client, TABLE)
        app = build(
            settings, directory or Directory(member()), None, lambda: NOW, NoExceptions(), sechub=store or self.store
        )
        response = app(event(f"GET /api/{path}", query, claims, **parameters))
        assert response["headers"]["cache-control"] == "no-store"
        return response["statusCode"], json.loads(response["body"])

    def ids(self, **query: str) -> list[int]:
        status, body = self.get("failures", query)
        assert (status, body["total"]) == (200, len(body["failures"]))
        return [int(each["finding_id"]) for each in body["failures"]]


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> Iterator[Cloud]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    with mock_aws():
        yield Cloud(boto3.client("dynamodb"))


def filled(cloud: Cloud) -> Cloud:
    cloud.seed(seven(), accounts())
    return cloud


@pytest.mark.parametrize(
    ("name", "state"), [("failures", None), ("failures_suppressed", "suppressed"), ("failures_solved", "solved")]
)
def test_the_lists_are_those_of_the_examples(cloud: Cloud, name: str, state: str | None) -> None:
    assert filled(cloud).get("failures", {"state": state} if state else None) == (200, example(name))


def test_each_detail_is_that_of_its_example(cloud: Cloud) -> None:
    filled(cloud)
    for path in EXAMPLES.glob("failure_*.json"):
        expected = example(path.stem)
        assert cloud.get("failures/{finding_id}", finding_id=expected["finding_id"]) == (200, expected)


@pytest.mark.parametrize(
    ("name", "mark", "failure"),
    [
        ("accounts", "2030-01-21", None),
        ("accounts_old", "2030-01-19", None),
        (
            "accounts_report_failed",
            "2030-01-20",
            FailedReading(Reason.UNKNOWN_VERSION, at("2030-01-21"), "20300121T110000Z-0a1b2c3d"),
        ),
        ("accounts_list_failed", "2030-01-20", FailedReading(Reason.UNREADABLE, at("2030-01-21", "11:50"))),
    ],
)
def test_the_accounts_are_those_of_the_examples(
    cloud: Cloud, name: str, mark: str, failure: FailedReading | None
) -> None:
    cloud.seed(seven(), accounts(mark), at(mark), failure)

    expected = example(name)
    # In the two failed readings the examples keep the order of the other states: the contract orders the accounts of
    # one state and the same findings by name.
    failed = [each for each in expected["accounts"] if each["state"] == "scan_failed"]
    expected["accounts"][len(expected["accounts"]) - len(failed) :] = sorted(failed, key=lambda each: str(each["name"]))
    assert cloud.get("accounts") == (200, expected)


def test_before_the_first_report_there_is_nothing_to_show(cloud: Cloud) -> None:
    assert cloud.get("accounts") == (200, example("accounts_no_report"))
    assert cloud.get("failures") == (200, example("failures_no_report"))
    cloud.seed([], [], None, FailedReading(Reason.NOT_VALID, at("2030-01-21"), "20300121T110000Z-0a1b2c3d"))
    assert cloud.get("accounts") == (200, example("accounts_first_failed"))


def test_a_half_written_first_load_is_shown_without_a_date(cloud: Cloud) -> None:
    cloud.seed(seven(), accounts(), None)

    status, body = cloud.get("accounts")
    assert (status, body["report_at"], body["old"], len(body["accounts"])) == (200, None, False, 5)
    status, body = cloud.get("failures/{finding_id}", finding_id="1".zfill(32))
    assert (status, body["last_seen"]) == (200, body["open_since"])


def test_every_filter_applies_alone_and_together(cloud: Cloud) -> None:
    filled(cloud)

    assert cloud.ids(account=REFS["a"]) == [1, 2, 3]
    assert cloud.ids(region="us-west-2") == [2]
    assert cloud.ids(control="SAMPLE.1") == [1]
    assert cloud.ids(severity="high") == [1, 2]
    assert cloud.ids(state="open") == [1, 3, 4]
    assert cloud.ids(state="reopened") == [2]
    assert cloud.ids(state="not_evaluated") == [3]
    together = {"account": REFS["a"], "region": "us-east-2", "control": "SAMPLE.1", "severity": "high"}
    assert cloud.ids(**together, state="open") == [1]
    assert cloud.ids(**together, state="solved") == []
    assert cloud.ids(account=REFS["e"], state="solved", severity="low") == [7]
    assert cloud.get("failures", {"control": "SAMPLE.99"}) == (200, example("failures_none"))


@pytest.mark.parametrize(
    "query",
    [
        {"account": "f" * 32},
        {"account": "000000010000"},
        {"region": "US East"},
        {"region": ""},
        {"control": "a#b"},
        {"severity": "no_severity"},
        {"state": "accepted"},
        {"cursor": "next"},
        {"repository": "1"},
    ],
)
def test_a_parameter_out_of_its_form_is_refused(cloud: Cloud, query: dict[str, str]) -> None:
    assert filled(cloud).get("failures", query) == (400, example("errors")["bad_request"]["body"])


def test_an_identifier_is_checked_before_the_table_is_read(cloud: Cloud) -> None:
    refusals = example("errors")
    for identifier in ("", "1", "A" * 32, "../accounts"):
        status, body = cloud.get("failures/{finding_id}", finding_id=identifier)
        assert (status, body) == (400, refusals["bad_request"]["body"])
    assert cloud.get("failures/{finding_id}", finding_id="0" * 32) == (404, refusals["not_found"]["body"])
    assert cloud.get("accounts", {"state": "open"})[0] == 400


@pytest.mark.parametrize("limit", ["PAGE_SIZE", "MAX_LIST_BYTES"])
def test_the_pages_follow_the_cursor(cloud: Cloud, monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    from findings_tracker.adapters import failures_api

    filled(cloud)
    module, value = (read_failures, 3) if limit == "PAGE_SIZE" else (failures_api, 2000)
    monkeypatch.setattr(module, limit, value)
    seen: list[str] = []
    query: dict[str, str] = {}
    while True:
        status, body = cloud.get("failures", query)
        assert (status, body["total"]) == (200, 4) and body["failures"]
        seen += [each["finding_id"] for each in body["failures"]]
        if body["next"] is None:
            break
        query = {"cursor": body["next"]}
    assert seen == [each["finding_id"] for each in example("failures")["failures"]]


def test_a_link_and_a_name_are_checked_again_and_dates_have_no_fraction(cloud: Cloud) -> None:
    finding, events = stored(example("failure_open"))
    finding = replace(
        finding,
        remediation_url="https://docs.aws.amazon.com.example/x",
        open_since=finding.open_since + timedelta(microseconds=5),
    )
    cloud.seed([(finding, events)], accounts(letters="a"))

    status, body = cloud.get("failures/{finding_id}", finding_id=finding.finding_id)

    assert (status, body["remediation_url"]) == (200, None)
    assert body["open_since"] == "2029-12-17T11:00:00+00:00"


@pytest.mark.parametrize(
    ("path", "parameters"),
    [("accounts", {}), ("failures", {}), ("failures/{finding_id}", {"finding_id": "1".zfill(32)})],
)
def test_outside_secops_nothing_is_given(cloud: Cloud, path: str, parameters: dict[str, Any]) -> None:
    filled(cloud)
    refusals = example("errors")

    outsider = cloud.get(path, directory=Directory(None), **parameters)
    assert outsider == (403, refusals["forbidden"]["body"])
    assert cloud.get(path, claims={}, **parameters) == (401, refusals["unauthorized"]["body"])


class NoFindings:
    """A history of the repositories without findings."""

    def listed(self, *, solved: bool) -> list[Listed]:
        return []

    def records(self) -> Mapping[Stream, StreamRecord]:
        return {}

    def history(self, finding_id: str) -> None:
        return None

    def received(self, before: str | None) -> list[ReceivedScan]:
        return []


class Failing:
    def get_item(self, **request: Any) -> Any:
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "demo-prod"}}, "GetItem")

    def get_paginator(self, name: str) -> Any:
        return self.get_item()


@pytest.mark.parametrize(
    ("client", "settings", "reason"),
    [
        (Failing(), SETTINGS, "store_unavailable"),
        (None, {k: v for k, v in SETTINGS.items() if k != "SECHUB_TABLE"}, "SECHUB_TABLE"),
    ],
)
def test_without_its_table_only_the_new_routes_fail(
    cloud: Cloud, capsys: pytest.CaptureFixture[str], client: Any, settings: dict[str, str], reason: str
) -> None:
    app = build(
        settings,
        Directory(member()),
        NoFindings(),
        lambda: NOW,
        NoExceptions(),
        sechub=None if client is None else DynamoSechub(client, TABLE),
    )
    routes: list[tuple[str, dict[str, Any]]] = [
        ("accounts", {}),
        ("failures", {}),
        ("failures/{finding_id}", {"finding_id": "1".zfill(32)}),
    ]
    for path, parameters in routes:
        response = app(event(f"GET /api/{path}", **parameters))
        assert (response["statusCode"], json.loads(response["body"])) == (503, example("errors")["unavailable"]["body"])
    assert app(event("GET /api/findings"))["statusCode"] == 200
    lines = logged(capsys)
    assert {line.get("reason") for line in lines if line.get("route") != "findings"} == {reason}
    assert "demo-" not in json.dumps(lines)


def test_nothing_of_an_account_or_a_resource_reaches_the_log(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    filled(cloud)
    cloud.get("accounts")
    cloud.get("failures", {"account": REFS["a"]})
    cloud.get("failures/{finding_id}", finding_id="1".zfill(32))

    lines = logged(capsys)

    assert [line["route"] for line in lines] == ["accounts", "failures", "failure"]
    text = json.dumps(lines)
    assert not any(value in text for value in ("demo-", "sample-bucket", "0000000", REFS["a"]))
