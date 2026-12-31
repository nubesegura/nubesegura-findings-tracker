"""The state of the repositories as the portal reads it (check C16), from the table of moto."""

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest
from moto import mock_aws
from tests.backend.test_state_api import NoExceptions

from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.state_reader import StateReader, create_client
from findings_tracker.application.process import Pending, Stream, StreamRecord
from findings_tracker.application.read_state import ReadState
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.history import Outcome, ScanRecord, StreamState
from findings_tracker.domain.registry import Registry, Repository
from findings_tracker.domain.report import FailureReason, ScanOrder, Severity, Tool
from findings_tracker.domain.repository_state import RepositoryState, ToolState

NOW = datetime(2030, 3, 1, tzinfo=UTC)
TABLE = "sample-history"


def repository(repository_id: int, name: str | None) -> Repository:
    workflows = {tool: ".github/workflows/sample.yml" for tool in (Tool.CHECKOV, Tool.GITLEAKS)}
    return Repository(repository_id, name, workflows, 1, frozenset(), None, "main")


REGISTRY = Registry(1, (repository(1, "clean"), repository(2, "silent"), repository(3, "broken"), repository(4, None)))


def record(days_ago: int = 1, failed: bool = False, **open_by_severity: int) -> StreamRecord:
    at = NOW - timedelta(days=days_ago)
    outcome, reason = (Outcome.FAILED, FailureReason.TOOL_ERROR) if failed else (Outcome.PROCESSED, None)
    order = ScanOrder(1, 1, 1)
    scan = ScanRecord(order, at, "a" * 40, "1.0", outcome, reason)
    totals: dict[Severity | None, int] = {Severity(name): count for name, count in open_by_severity.items()}
    return StreamRecord(1, StreamState(order, None if failed else at), None, scan, totals)


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    with mock_aws():
        client = boto3.client("dynamodb")
        keys = [("PK", "HASH"), ("SK", "RANGE")]
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("PK", "SK", "G1PK", "G1SK")],
            KeySchema=[{"AttributeName": name, "KeyType": kind} for name, kind in keys],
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
        yield client


def store(client: Any, key: str, tool: Tool, stored: StreamRecord) -> None:
    DynamoHistory(client, TABLE).seed(Stream(key, tool), [], [], [], stored)


def test_the_four_states_the_order_and_the_old_scan(client: Any) -> None:
    store(client, "1", Tool.CHECKOV, record())
    store(client, "1", Tool.GITLEAKS, record(days_ago=31))
    store(client, "2", Tool.CHECKOV, record())
    store(client, "3", Tool.CHECKOV, record(failed=True))
    store(client, "4", Tool.CHECKOV, record(failed=True, high=2))
    calls: list[tuple[str, Any]] = []
    reader = create_client()
    reader.meta.events.register(
        "provide-client-params.dynamodb", lambda params, model, **_: calls.append((model.name, dict(params)))
    )

    state = ReadState(REGISTRY, StateReader(reader, TABLE), NoExceptions(), {4: "hidden"}, lambda: NOW)()

    assert [(each.name, each.status.state) for each in state.repositories] == [
        ("hidden", RepositoryState.WITH_FINDINGS),
        ("broken", RepositoryState.SCAN_FAILED),
        ("silent", RepositoryState.NOT_SCANNED),
        ("clean", RepositoryState.NO_FINDINGS),
    ]
    assert state.repositories[0].status.open_by_severity == {Severity.HIGH: 2}
    assert [tool.old_by_days for tool in state.repositories[3].status.tools] == [None, 31]
    queried = [(name, params["ExpressionAttributeValues"], params.get("ConsistentRead")) for name, params in calls]
    # The index of the findings offers no consistent read.
    assert queried == [("Query", {":pk": {"S": "STATE"}}, True), ("Query", {":pk": {"S": "ACTIVE"}}, None)]


def half_written(stored: StreamRecord) -> StreamRecord:
    """A clean or a dirty stream whose next scan is stopped between its transactions (design 4.4)."""
    return replace(stored, pending=Pending(ScanOrder(1, 2, 1), NOW, "b" * 40, False))


@pytest.mark.parametrize(
    ("before", "expected"),
    [(record(), RepositoryState.SCAN_FAILED), (record(high=1), RepositoryState.WITH_FINDINGS)],
    ids=["was-clean", "had-findings"],
)
@pytest.mark.parametrize("tool", [Tool.GITLEAKS, Tool.PIP_AUDIT], ids=["expected", "no-longer-expected"])
def test_a_half_written_scan_never_reads_as_no_findings(
    client: Any, before: StreamRecord, expected: RepositoryState, tool: Tool
) -> None:
    for clean in {Tool.CHECKOV, Tool.GITLEAKS} - {tool}:
        store(client, "1", clean, record())
    store(client, "1", tool, half_written(before))
    registry = Registry(1, (repository(1, "sample"),))

    [listed] = ReadState(registry, StateReader(client, TABLE), NoExceptions(), {}, lambda: NOW)().repositories

    assert listed.status.state is expected
    [status] = [each for each in listed.status.tools if each.tool is tool]
    assert status.last_scan is not None
    assert (status.state, status.last_scan.at) == (ToolState.FAILED, NOW)


def test_the_first_scan_of_a_tool_half_written_is_a_failed_one(client: Any) -> None:
    store(client, "1", Tool.CHECKOV, record())
    store(client, "1", Tool.GITLEAKS, half_written(StreamRecord()))
    registry = Registry(1, (repository(1, "sample"),))

    [listed] = ReadState(registry, StateReader(client, TABLE), NoExceptions(), {}, lambda: NOW)().repositories

    assert listed.status.state is RepositoryState.SCAN_FAILED


def test_a_table_that_does_not_answer_gives_no_state(client: Any) -> None:
    with pytest.raises(StoreUnavailableError):
        ReadState(REGISTRY, StateReader(create_client(), "missing"), NoExceptions(), {}, lambda: NOW)()
