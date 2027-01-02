"""The Security Hub list and detail: what is read and what is refused (design of spec 006, section 4)."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.domain import sechub_report as report
from findings_tracker.domain.sechub_report import Reason, SechubError

SAMPLES = Path(__file__).parents[2] / "samples/sechub"
NOW = datetime(2026, 1, 5, tzinfo=UTC)


def sample(name: str) -> bytes:
    return (SAMPLES / f"{name}.json").read_bytes()


def document(name: str = "day1") -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(sample(name))
    return loaded


def first() -> report.ListedReport:
    return report.parse_list(sample("totals"), now=NOW)[0]


def refused(data: bytes) -> Reason:
    with pytest.raises(SechubError) as error:
        report.parse_detail(data, first())
    assert str(error.value) == error.value.reason.value
    return error.value.reason


def test_the_list_and_every_report_of_the_story_are_read() -> None:
    listed = report.parse_list(sample("totals"), now=NOW)
    assert [each.day for each in listed] == [date(2026, 1, day) for day in (1, 2, 3, 4)]
    details = [report.parse_detail(sample(f"day{n}"), each) for n, each in enumerate(listed, 1)]
    assert [row.repo_name for row in details[0].rows] == ["demo-api", "demo-web", None, None]
    assert details[0].at == datetime(2026, 1, 1, 11, 0, 5, tzinfo=UTC)


@pytest.mark.parametrize(("given", "stored"), [(None, None), ("", None), ("demo-api", "demo-api")])
def test_the_repository_is_optional(given: str | None, stored: str | None) -> None:
    loaded = document()
    loaded["findings"][0]["repo_name"] = given
    assert report.parse_detail(json.dumps(loaded).encode(), first()).rows[0].repo_name == stored


@pytest.mark.parametrize("given", [None, "", "demo-project", "d" * 256])
def test_the_project_is_admitted_and_ignored(given: str | None) -> None:
    loaded = document()
    without = report.parse_detail(json.dumps(loaded).encode(), first())
    loaded["findings"][0]["project_name"] = given
    assert report.parse_detail(json.dumps(loaded).encode(), first()) == without


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("unknown-version", Reason.UNKNOWN_VERSION),
        ("extra-field", Reason.NOT_VALID),
        ("other-link", Reason.NOT_VALID),
        ("no-findings", Reason.NO_FINDINGS),
        ("not-json", Reason.NOT_VALID),
    ],
)
def test_rejected_samples(name: str, reason: Reason) -> None:
    assert refused(sample(f"rejected-{name}")) is reason


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("account_id", "demo"),
        ("region", "demo#region"),
        ("region", "d" * 129),
        ("control_id", "démo.1"),
        ("control_id", "demo\u200bcontrol"),
        ("resource_id", "d" * 2049),
        ("resource_id", "demo-\ud800"),
        ("control_title", "d" * 1025),
        ("account_name", "d" * 257),
        ("repo_name", "d" * 257),
        ("project_name", "d" * 257),
        ("project_name", 1),
        ("severity", "demo"),
        ("state", "demo"),
        ("suppressed", 1),
        ("first_seen", "2026-13-01T00:00:00Z"),
        ("last_seen", "yesterday"),
        ("remediation_url", "http://docs.aws.amazon.com/demo"),
    ],
)
def test_a_bad_field_refuses_the_report(field: str, value: object) -> None:
    loaded = document()
    loaded["findings"][0][field] = value
    assert refused(json.dumps(loaded).encode()) is Reason.NOT_VALID


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": "20260101T110000Z-ffffffff"},
        {"generated_at": "2026-01-02T11:00:00Z"},
        {"coverage": [{}]},
        {"schema_version": "1"},
    ],
)
def test_a_bad_header_refuses_the_report(change: dict[str, Any]) -> None:
    assert refused(json.dumps(document() | change).encode()) is Reason.NOT_VALID


@pytest.mark.parametrize("control", ["EC2.2", "CloudFront.13"])
def test_real_regions_and_controls_are_read(control: str) -> None:
    loaded = document()
    loaded["findings"][0] |= {"region": "us-east-1", "control_id": control}
    row = report.parse_detail(json.dumps(loaded).encode(), first()).rows[0]
    assert (row.region, row.control_id) == ("us-east-1", control)


@pytest.mark.parametrize("piece", [b"{},", b"[],"])
def test_too_many_values_are_refused_before_the_json_is_built(monkeypatch: pytest.MonkeyPatch, piece: bytes) -> None:
    def not_reached(data: bytes) -> object:
        raise AssertionError("the document was built")

    listed = first()
    monkeypatch.setattr(report, "load_json", not_reached)
    data = b'{"findings":[' + piece * (report.MAX_DETAIL_VALUES // 2) + piece + b"0]}"
    assert len(data) < report.MAX_DETAIL_BYTES
    with pytest.raises(SechubError) as error:
        report.parse_detail(data, listed)
    assert error.value.reason is Reason.TOO_LARGE


def test_a_missing_field_and_a_large_file_are_refused() -> None:
    loaded = document()
    del loaded["findings"][0]["resource_id"]
    assert refused(json.dumps(loaded).encode()) is Reason.NOT_VALID
    assert refused(b" " * (report.MAX_DETAIL_BYTES + 1)) is Reason.TOO_LARGE


def entry(day: str, run_id: str) -> bytes:
    return json.dumps({"schema_version": 1, "reports": [{"date": day, "run_id": run_id}]}).encode()


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (sample("rejected-list-entry"), Reason.NOT_VALID),
        (sample("rejected-list-version"), Reason.UNKNOWN_VERSION),
        (b'{"schema_version": 1}', Reason.NOT_VALID),
        (b"[]", Reason.NOT_VALID),
        (b" " * (report.MAX_LIST_BYTES + 1), Reason.TOO_LARGE),
        (entry("2026-01-02", "20260101T110000Z-00000001"), Reason.NOT_VALID),
        (entry("2026-01-05", "20260105T001100Z-00000001"), Reason.NOT_VALID),
        (entry("2026-01-05", "20260105T990000Z-00000001"), Reason.NOT_VALID),
    ],
)
def test_a_bad_list_is_refused(data: bytes, reason: Reason) -> None:
    with pytest.raises(SechubError) as error:
        report.parse_list(data, now=NOW)
    assert error.value.reason is reason


def test_a_clock_a_little_ahead_is_accepted() -> None:
    listed = report.parse_list(entry("2026-01-05", "20260105T000900Z-00000001"), now=NOW)
    assert listed[0].at == NOW + timedelta(minutes=9)


def test_hidden_characters_are_replaced() -> None:
    assert report.clean("demo\x00\u202ename\n") == "demo\ufffd\ufffdname\ufffd"
