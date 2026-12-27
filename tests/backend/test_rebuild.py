"""The rebuild of the history into a new table (design 4.8, check C7)."""

import json
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from botocore.exceptions import ClientError
from scripts import rebuild as script
from tests.backend.test_process import (
    BUCKET,
    ENVIRON,
    ROOT,
    SAMPLES,
    TABLE,
    Client,
    Cloud,
    checkov,
    cloud,
    credentials,
    event,
    gitleaks,
    items,
    put,
    scan_counts,
)

from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.application.rebuild import TargetRefusedError, check_tables
from findings_tracker.application.severity import Advisory
from findings_tracker.domain.history import Status, StreamState
from findings_tracker.domain.report import ScanOrder, Severity, Tool
from services.process.app import build

__all__ = ["cloud", "credentials"]

TARGET = "sample-history-rebuild"


class Database:
    def __init__(self, label: Severity | None = Severity.HIGH) -> None:
        self.label = label
        self.asked: list[str] = []

    def advisory(self, identifier: str) -> Advisory | None:
        self.asked.append(identifier)
        return Advisory(self.label, None, ())


def scans(cloud: Cloud) -> None:
    """Five scans of each tool: findings open, stay, are solved and come back; one scan fails."""
    failed = SAMPLES[Tool.CHECKOV] | {"result": "failed", "reason": "timeout"}
    failed = {name: failed[name] for name in ("schema_version", "tool", "result", "reason")}
    series: list[dict[Tool, Any]] = [
        {Tool.CHECKOV: checkov(range(4)), Tool.GITLEAKS: gitleaks(range(4))},
        {Tool.CHECKOV: checkov(range(1, 5)), Tool.GITLEAKS: gitleaks(range(2))},
        {Tool.CHECKOV: failed},
        {Tool.CHECKOV: checkov(range(2), line=9), Tool.GITLEAKS: gitleaks(range(1, 5))},
        {Tool.CHECKOV: checkov(range(6)), Tool.GITLEAKS: gitleaks(range(5))},
    ]
    for number, reports in enumerate(series, start=1):
        for tool, report in (reports | {Tool.PIP_AUDIT: SAMPLES[Tool.PIP_AUDIT]}).items():
            live(cloud, number, report, tool)


def live(cloud: Cloud, number: int, report: Any, tool: Tool = Tool.CHECKOV) -> None:
    """One report received and processed in the current table."""
    process = build(ENVIRON, S3ReportStore(cloud.s3, BUCKET), DynamoHistory(cloud.table, TABLE), source=Database())
    process(event(put(cloud, number, report, tool)))


def expire(cloud: Cloud, *runs: int) -> None:
    for each in cloud.s3.list_objects_v2(Bucket=BUCKET, Prefix="reports/").get("Contents", []):
        if int(each["Key"].split("/")[-1].split("-")[1]) in runs:
            cloud.s3.delete_object(Bucket=BUCKET, Key=each["Key"])


def create(cloud: Cloud, name: str = TARGET) -> None:
    described = cloud.table.describe_table(TableName=TABLE)["Table"]
    index = described["GlobalSecondaryIndexes"][0]
    cloud.table.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=described["AttributeDefinitions"],
        KeySchema=described["KeySchema"],
        GlobalSecondaryIndexes=[{key: index[key] for key in ("IndexName", "KeySchema", "Projection")}],
    )


def run(cloud: Cloud, *extra: str, client: Any = None, database: Database | None = None, target: str = TARGET) -> int:
    argv = ["--reports-bucket", BUCKET, "--source-table", TABLE, "--target-table", target]
    argv += ["--registry", str(ROOT / "config/repositories.json"), *extra]
    return script.main(argv, table=client or cloud.table, s3=cloud.s3, source=database or Database(None))


def contents(cloud: Cloud, table: str) -> list[str]:
    """Every item, without the counter of writes of each stream."""
    pages = cloud.table.get_paginator("scan").paginate(TableName=table)
    found = [dict(item) for page in pages for item in page["Items"]]
    for item in found:
        if item["PK"]["S"] == "STATE":
            del item["version"]
        # The moment of the question; the severity is what has to match.
        item.pop("asked_at", None)
    return sorted(json.dumps(item, sort_keys=True) for item in found)


def test_applying_the_reports_again_gives_the_same_findings_dates_and_events(
    cloud: Cloud, capsys: pytest.CaptureFixture[str]
) -> None:
    scans(cloud)
    before = contents(cloud, TABLE)
    create(cloud)
    database = Database(None)
    capsys.readouterr()

    assert run(cloud, database=database) == 0

    assert contents(cloud, TARGET) == before
    assert contents(cloud, TABLE) == before
    assert any('"findings_count": {"N": "4"}' in item for item in before)
    # The answers about the severities are copied, not asked again.
    assert database.asked == []
    shown = capsys.readouterr().out
    assert "applied 14, left 0," in shown
    for private in ("sample", "SC-AWS", "AWS::", "PYSEC", "Bucket", "high"):
        assert private not in shown


def test_a_rebuild_counts_the_older_records_except_the_late_one(cloud: Cloud) -> None:
    for number, size in ((2, 3), (3, 1), (1, 2)):  # the last one is late
        live(cloud, number, checkov(range(size)))
    assert scan_counts(cloud) == {1: 2, 2: 3, 3: 1}
    for item in items(cloud):
        if item["SK"]["S"].startswith("R#"):
            key = {name: item[name] for name in ("PK", "SK")}
            cloud.table.update_item(TableName=TABLE, Key=key, UpdateExpression="REMOVE findings_count")
    create(cloud)

    assert run(cloud) == 0

    assert scan_counts(cloud, TARGET) == {1: None, 2: 3, 3: 1}


@pytest.mark.parametrize("oldest", [2, 4, 6], ids=["most-kept", "few-kept", "none-kept"])
def test_the_events_before_the_oldest_report_are_kept(cloud: Cloud, oldest: int) -> None:
    scans(cloud)
    expire(cloud, *range(1, oldest))
    create(cloud)

    assert run(cloud) == 0

    def history(table: str) -> list[str]:
        """Identifier, dates, status and events: the attributes come from whatever report is left."""
        found = []
        for text in contents(cloud, table):
            item = json.loads(text)
            if item["SK"]["S"].startswith("K#"):
                names = ("SK", "finding_id", "status", "opened_at", "open_since", "solved_at", "severity")
                found.append(json.dumps([item[name] for name in names]))
            elif item["SK"]["S"].startswith(("E#", "R#")):
                found.append(text)
        return sorted(found)

    assert history(TARGET) == history(TABLE)


def test_it_stops_and_goes_on(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    scans(cloud)
    create(cloud)

    def interrupt(call: int, send: Callable[[], Any]) -> Any:
        if call == 4:
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "secret name"}}, "Write")
        return send()

    assert run(cloud, "--max-reports", "2") == 0
    assert "applied 2, left 12," in capsys.readouterr().out
    assert run(cloud, client=Client(cloud.table, interrupt)) == 1
    shown = capsys.readouterr().out
    assert "stopped: StoreUnavailableError" in shown and "secret" not in shown
    assert run(cloud) == 0
    assert contents(cloud, TARGET) == contents(cloud, TABLE)
    assert run(cloud) == 0
    assert "applied 0, left 0, already applied 14," in capsys.readouterr().out.splitlines()[-1]


@pytest.mark.parametrize("target", [TABLE, "tb-useast2-fndtrack-history-org", "sample-history-restore-org"])
def test_it_never_writes_into_a_table_that_is_not_for_a_rebuild(
    cloud: Cloud, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    scans(cloud)
    client = Client(cloud.table)
    before = items(cloud)

    assert run(cloud, client=client, target=target) == 1

    assert client.calls == [] and items(cloud) == before
    assert "stopped: TargetRefusedError" in capsys.readouterr().out


def test_the_source_table_is_never_the_target() -> None:
    with pytest.raises(TargetRefusedError):
        check_tables("a-rebuild-table", "a-rebuild-table")
    check_tables(TABLE, TARGET)


@pytest.mark.parametrize(
    ("order", "expired"),
    [((1, 3, 2), ()), ((1, 3, 2), (1, 3)), ((1, 3, 2), (1,)), ((3, 1), ())],
    ids=["between-reports", "the-only-one-left", "the-oldest-left", "before-the-first"],
)
def test_a_late_scan_is_not_applied_and_does_not_mark_the_cut(
    cloud: Cloud, order: tuple[int, ...], expired: tuple[int, ...]
) -> None:
    # Only the late report would open or solve anything here.
    reports = {1: checkov(range(2)), 2: checkov(range(5)), 3: checkov(range(1, 2))}
    for number in order:
        live(cloud, number, reports[number])
    expire(cloud, *expired)
    create(cloud)

    assert run(cloud) == 0

    assert contents(cloud, TARGET) == contents(cloud, TABLE)


def skipped(*resources: int) -> dict[str, Any]:
    """A report that does not have these resources and could not evaluate them."""
    row = SAMPLES[Tool.CHECKOV]["findings"][0]
    missing = [
        {"check_id": row["check_id"], "file_path": row["file_path"], "resource": f"AWS::S3::Bucket.Sample{number}"}
        for number in resources
    ]
    return checkov(range(9, 10), not_evaluated=missing)


SEEN, MISSED, GONE = checkov(range(1)), skipped(0), checkov(range(9, 10))


@pytest.mark.parametrize(
    ("reports", "oldest"),
    [
        ((SEEN, MISSED, GONE, GONE), 4),
        ((SEEN, MISSED, SEEN, MISSED, GONE), 4),
        ((SEEN, MISSED, SEEN, MISSED, GONE), 5),
        ((SEEN, MISSED, MISSED, SEEN), 3),
        ((SEEN, MISSED, SEEN, GONE), 4),
        ((SEEN, MISSED, SEEN, GONE, GONE), 5),
        ((SEEN, MISSED, SEEN, MISSED, SEEN, MISSED), 4),
    ],
    ids=[
        "missed-then-solved",
        "seen-and-missed-again",
        "both-before",
        "missed-across",
        "seen-then-solved-after",
        "seen-then-solved-before",
        "missed-before-and-after",
    ],
)
def test_the_last_date_seen_at_the_cut(cloud: Cloud, reports: tuple[Any, ...], oldest: int) -> None:
    for number, report in enumerate(reports, start=1):
        live(cloud, number, report)
    expire(cloud, *range(1, oldest))
    create(cloud)

    assert run(cloud) == 0

    def told(table: str) -> list[str]:
        found = [json.loads(text) for text in contents(cloud, table)]
        return sorted(
            json.dumps([item["SK"], item.get("status"), item.get("last_seen"), item.get("solved_at")])
            for item in found
            if item["SK"]["S"].startswith(("K#", "E#"))
        )

    assert told(TARGET) == told(TABLE)


def test_a_run_never_writes_over_what_another_wrote(cloud: Cloud) -> None:
    scans(cloud)
    expire(cloud, 1, 2)
    create(cloud)
    assert run(cloud) == 0
    done = contents(cloud, TARGET)
    history = DynamoHistory(cloud.table, TARGET)
    # What a second run that started at the same time would do: seed each stream again.
    for stream, record in history.records().items():
        stale = replace(record, version=1, state=StreamState(ScanOrder(1, 1, 1), None), open_by_severity={})
        findings = [
            replace(each, finding=replace(each.finding, status=Status.SOLVED)) for each in history.read(stream).findings
        ]
        history.seed(stream, findings, [], history.scans(stream), stale)

    assert contents(cloud, TARGET) == done


def test_only_one_run_at_a_time(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    scans(cloud)
    create(cloud)
    inner: list[int] = []

    def meanwhile(call: int, send: Callable[[], Any]) -> Any:
        if call == 1:
            inner.append(run(cloud))
        return send()

    assert run(cloud, client=Client(cloud.table, meanwhile)) == 0
    assert inner == [1] and "stopped: AnotherRunError" in capsys.readouterr().out
    # The lock goes with the run that held it.
    assert run(cloud) == 0


def test_the_reports_that_expired_without_being_applied_are_counted(
    cloud: Cloud, capsys: pytest.CaptureFixture[str]
) -> None:
    for number in range(1, 6):
        live(cloud, number, checkov(range(number)))
    create(cloud)
    assert run(cloud, "--max-reports", "2") == 0
    assert "applied 2, left 3, already applied 0, expired without being applied 0" in capsys.readouterr().out
    expire(cloud, 3, 4)

    assert run(cloud) == 0

    assert "applied 1, left 0, already applied 2, expired without being applied 2" in capsys.readouterr().out
