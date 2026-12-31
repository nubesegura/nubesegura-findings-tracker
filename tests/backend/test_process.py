"""The processing of stored reports against the S3 and DynamoDB of moto.

moto checks the conditions and cancels a transaction as a whole, but it never answers `TransactionConflict` or
throttles, and it does not apply the 4 MB of a transaction: those answers are injected, and the limit is checked on the
requests that are sent.
"""

import gzip
import importlib
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from findings_tracker.adapters import history_table
from findings_tracker.adapters.history_table import DynamoHistory, create_client
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.adapters.tools import gitleaks as gitleaks_tool
from findings_tracker.application.process import MAX_ATTEMPTS
from findings_tracker.domain import identity
from findings_tracker.domain.report import FailureReason, Tool, failed_mark
from services.process.app import App, ProcessingFailedError, build

ROOT = Path(__file__).parents[2]
NOW = datetime(2030, 1, 15, tzinfo=UTC)
BUCKET, TABLE = "sample-bucket", "sample-history"
# A list with a private and a second repository: the committed one has a single pilot until the own address.
ENVIRON = {
    "REPORTS_BUCKET": BUCKET,
    "HISTORY_TABLE": TABLE,
    "REGISTRY_FILE": str(ROOT / "tests/data/repositories.json"),
}
REPOSITORY = "1482442696"  # listed
SAMPLES: dict[Tool, dict[str, Any]] = {
    tool: json.loads((ROOT / f"samples/{tool}/appeared.json").read_bytes()) for tool in Tool
}


@dataclass
class Cloud:
    s3: Any
    table: Any


@pytest.fixture
def credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")


@pytest.fixture
def cloud(credentials: None) -> Iterator[Cloud]:
    with mock_aws():
        yield _cloud()


def _cloud() -> Cloud:
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": "us-east-2"})
    table = create_client()
    names = ("PK", "SK", "G1PK", "G1SK")
    table.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in names],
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
    return Cloud(s3, table)


class Client:
    """A DynamoDB client that records the calls and runs `around` in place of each transaction."""

    def __init__(self, real: Any, around: Callable[[int, Callable[[], Any]], Any] | None = None) -> None:
        self.real = real
        self.around = around
        self.calls: list[str] = []
        self.transactions: list[list[dict[str, Any]]] = []

    def __getattr__(self, name: str) -> Any:
        self.calls.append(name)
        return getattr(self.real, name)

    def transact_write_items(self, **request: Any) -> Any:
        self.calls.append("transact_write_items")
        self.transactions.append(request["TransactItems"])

        def send() -> Any:
            return self.real.transact_write_items(**request)

        return self.around(len(self.transactions), send) if self.around else send()


def app(cloud: Cloud, client: Any = None) -> App:
    history = DynamoHistory(client or cloud.table, TABLE)
    return build(ENVIRON, S3ReportStore(cloud.s3, BUCKET), history)


def put(cloud: Cloud, run: int, report: Mapping[str, Any] | bytes, tool: Tool = Tool.CHECKOV, **kwargs: str) -> str:
    repository = kwargs.get("repository", REPOSITORY)
    key = f"reports/{repository}/{tool}/0001-{run:010d}-0001.json.gz"
    body = report if isinstance(report, bytes) else gzip.compress(json.dumps(report).encode())
    metadata = {"commit": f"{run:040x}", "run-id": str(run), "received-at": (NOW + timedelta(days=run)).isoformat()}
    cloud.s3.put_object(Bucket=BUCKET, Key=key, Body=body, Metadata=metadata)
    return key


def event(*keys: str) -> dict[str, Any]:
    return {"Records": [{"s3": {"object": {"key": key}}} for key in keys]}


def checkov(resources: range, line: int = 1, **changes: Any) -> dict[str, Any]:
    row = SAMPLES[Tool.CHECKOV]["findings"][0]
    rows = [row | {"resource": f"AWS::S3::Bucket.Sample{n}", "line": line} for n in resources]
    return SAMPLES[Tool.CHECKOV] | {"findings": rows} | changes


def gitleaks(values: range) -> dict[str, Any]:
    """One leak for each value; two values of the same first commit are told apart by their number."""
    rows = [
        {"rule_id": "sample-rule", "file": "sample.txt", "line": n + 1, "scan": "history", "value": n + 1}
        | {"commit": f"{n // 2 + 1:040x}", "first_commit": f"{n // 2 + 1:040x}"}
        for n in values
    ]
    return SAMPLES[Tool.GITLEAKS] | {"findings": rows, "exclusions": []}


def items(cloud: Cloud, table: str = TABLE) -> list[dict[str, Any]]:
    return [item for page in cloud.table.get_paginator("scan").paginate(TableName=table) for item in page["Items"]]


def history(cloud: Cloud) -> list[str]:
    """The whole table, with each random identifier replaced by the key of its finding."""
    found = items(cloud)
    names = {item["finding_id"]["S"]: item["SK"]["S"] for item in found if "finding_id" in item}
    texts = [json.dumps(item, sort_keys=True) for item in found]
    for finding_id, name in names.items():
        texts = [text.replace(finding_id, name) for text in texts]
    return sorted(texts)


def state(cloud: Cloud, tool: Tool = Tool.CHECKOV, repository: str = REPOSITORY) -> dict[str, Any]:
    key = {"PK": {"S": "STATE"}, "SK": {"S": f"{repository}#{tool}"}}
    item: dict[str, Any] = cloud.table.get_item(TableName=TABLE, Key=key)["Item"]
    return item


def totals(cloud: Cloud, tool: Tool = Tool.CHECKOV) -> dict[str, int]:
    return {name: int(value["N"]) for name, value in state(cloud, tool)["open_by_severity"]["M"].items()}


def statuses(cloud: Cloud) -> dict[str, int]:
    found = [item["status"]["S"] for item in items(cloud) if "status" in item]
    return {status: found.count(status) for status in set(found)}


def events(cloud: Cloud) -> int:
    return sum(item["PK"]["S"].startswith("F#") for item in items(cloud))


def series(build_report: Callable[..., dict[str, Any]], size: int) -> list[dict[str, Any]]:
    """Opened; then solved, opened and kept; then reopened, solved and kept."""
    return [
        build_report(range(6 * size)),
        build_report(range(3 * size, 10 * size)),
        build_report(range(size, 7 * size)),
    ]


@pytest.mark.usefixtures("credentials")
@pytest.mark.parametrize("answered", [False, True], ids=["before-the-write", "after-the-write"])
@pytest.mark.parametrize(("tool", "build_report"), [(Tool.CHECKOV, checkov), (Tool.GITLEAKS, gitleaks)])
def test_an_interruption_at_any_step_ends_in_the_same_history(
    monkeypatch: pytest.MonkeyPatch, tool: Tool, build_report: Callable[..., dict[str, Any]], answered: bool
) -> None:
    # Small parts, so that a few findings give several steps.
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)

    def run(interrupted: int, step: int) -> tuple[list[str], list[int]]:
        """The final history and the transactions of each scan."""
        with mock_aws():
            own = _cloud()
            sent: list[int] = []
            for number, report in enumerate(series(build_report, 1), start=1):
                key = put(own, number, report, tool)
                if number == interrupted:

                    def fail(call: int, send: Callable[[], Any]) -> Any:
                        if call != step:
                            return send()
                        if answered:
                            send()
                        raise ClientError({"Error": {"Code": "ThrottlingException"}}, "TransactWriteItems")

                    with pytest.raises(ProcessingFailedError):
                        app(own, Client(own.table, fail))(event(key))
                client = Client(own.table)
                app(own, client)(event(key))
                sent.append(len(client.transactions))
            return history(own), sent

    expected, parts = run(0, 0)
    assert min(parts) > 1
    for number, steps in enumerate(parts, start=1):
        for step in range(1, steps + 1):
            assert run(number, step)[0] == expected, (number, step)


def test_a_large_scan_is_written_in_parts_with_exact_totals(cloud: Cloud) -> None:
    for number, report in enumerate(series(checkov, 10), start=1):
        client = Client(cloud.table)
        app(cloud, client)(event(put(cloud, number, report)))
        assert len(client.transactions) == 2
        assert all(len(actions) <= 92 for actions in client.transactions)
        assert not set(client.calls) - {"get_item", "get_paginator", "transact_write_items"}

    assert statuses(cloud) == {"open": 40, "reopened": 20, "solved": 40}
    assert totals(cloud) == {"high": 60}
    assert state(cloud)["pending"] == {"NULL": True}
    # 60 opened, then 30 solved and 40 opened, then 20 reopened and 30 solved.
    assert events(cloud) == 180


@pytest.mark.parametrize(("changes", "transactions"), [(45, 1), (46, 2)])
def test_up_to_45_changes_go_in_one_transaction(cloud: Cloud, changes: int, transactions: int) -> None:
    client = Client(cloud.table)

    app(cloud, client)(event(put(cloud, 1, checkov(range(changes)))))

    assert len(client.transactions) == transactions
    assert any("before" in item for item in items(cloud)) is False


def test_a_transaction_is_also_limited_by_its_size(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_BYTES", 3000)
    client = Client(cloud.table)

    app(cloud, client)(event(put(cloud, 1, checkov(range(5)))))

    assert len(client.transactions) > 1
    assert statuses(cloud) == {"open": 5}


def test_the_next_scan_finishes_the_pending_one_first(cloud: Cloud) -> None:
    def stop(call: int, send: Callable[[], Any]) -> Any:
        if call == 1:
            return send()
        raise ClientError({"Error": {"Code": "ThrottlingException"}}, "TransactWriteItems")

    first = put(cloud, 1, checkov(range(60)))
    with pytest.raises(ProcessingFailedError):
        app(cloud, Client(cloud.table, stop))(event(first))
    assert "M" in state(cloud)["pending"]
    assert state(cloud)["last_order"] == {"NULL": True}

    app(cloud)(event(put(cloud, 2, checkov(range(50)))))
    app(cloud)(event(first))

    assert statuses(cloud) == {"open": 50, "solved": 10}
    assert totals(cloud) == {"high": 50}
    assert state(cloud)["last_order"] == {"S": "0001-0000000002-0001"}


@pytest.mark.parametrize(
    ("size", "when"), [(3, 1), (6, 1), (6, 2)], ids=["one-transaction", "before-the-parts", "between-the-parts"]
)
@pytest.mark.parametrize("other", [2, 3], ids=["the-same-report", "a-newer-report"])
@pytest.mark.parametrize("existing", [False, True], ids=["new-stream", "stream-with-a-scan"])
def test_two_executions_of_one_stream(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch, size: int, other: int, when: int, existing: bool
) -> None:
    if size > 3:
        monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)
    if existing:
        app(cloud)(event(put(cloud, 1, checkov(range(size)))))
    # The second report no longer has the last finding and moves the lines; a newer one has them all.
    first = put(cloud, 2, checkov(range(size - 1), line=2))
    second = put(cloud, 3, checkov(range(size), line=3)) if other == 3 else first

    def race(call: int, send: Callable[[], Any]) -> Any:
        if call == when:
            app(cloud)(event(second))
        return send()

    app(cloud, Client(cloud.table, race))(event(first))

    # How the last finding ends. Between the parts, the newer report finishes the older one first, which solves it,
    # and then finds it again.
    if not existing:
        last = "open" if other == 3 else None
    elif other == 2:
        last = "solved"
    else:
        last = "open" if when == 1 else "reopened"
    expected = Counter({"open": size - 1}) + Counter([last] if last else [])
    assert statuses(cloud) == expected
    assert events(cloud) == size - 1 + {None: 0, "open": 1, "solved": 2, "reopened": 3}[last]
    assert totals(cloud) == {"high": size if last in ("open", "reopened") else size - 1}
    assert state(cloud)["last_order"] == {"S": f"0001-{other:010d}-0001"}


def test_a_finding_is_written_once_by_each_scan(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)
    key = put(cloud, 1, checkov(range(6)))

    def stop_at(step: int, other: bool = False) -> Callable[[int, Callable[[], Any]], Any]:
        def around(call: int, send: Callable[[], Any]) -> Any:
            if other and call == 1:
                # Another execution of the same report writes one more part and stops.
                with pytest.raises(ProcessingFailedError):
                    app(cloud, Client(cloud.table, stop_at(2)))(event(key))
            if call == step:
                raise ClientError({"Error": {"Code": "ThrottlingException"}}, "TransactWriteItems")
            return send()

        return around

    with pytest.raises(ProcessingFailedError):
        app(cloud, Client(cloud.table, stop_at(2)))(event(key))

    app(cloud, Client(cloud.table, stop_at(0, other=True)))(event(key))

    assert statuses(cloud) == {"open": 6}
    assert events(cloud) == 6


def test_an_event_is_never_overwritten(cloud: Cloud) -> None:
    app(cloud)(event(put(cloud, 1, checkov(range(1)))))
    [finding_id] = [item["finding_id"]["S"] for item in items(cloud) if "finding_id" in item]
    # The key that the next scan would use when it solves the finding.
    taken = {"PK": {"S": f"F#{finding_id}"}, "SK": {"S": "E#0001-0000000002-0001#solved"}}
    cloud.table.put_item(TableName=TABLE, Item=taken | {"commit": {"S": "kept"}})
    before = history(cloud)

    with pytest.raises(ProcessingFailedError):
        app(cloud)(event(put(cloud, 2, checkov(range(1, 2)))))

    assert history(cloud) == before


def test_a_history_of_another_identity_version_is_left_as_it_is(
    cloud: Cloud, capsys: pytest.CaptureFixture[str]
) -> None:
    app(cloud)(event(put(cloud, 1, checkov(range(2)))))
    cloud.table.put_item(TableName=TABLE, Item=state(cloud) | {"identity_version": {"N": "2"}})
    before = history(cloud)

    with pytest.raises(ProcessingFailedError):
        app(cloud)(event(put(cloud, 2, checkov(range(1)))))

    assert history(cloud) == before
    assert "IdentityVersionError" in capsys.readouterr().out


def test_late_and_repeated_reports_change_no_finding(cloud: Cloud) -> None:
    newest = put(cloud, 2, checkov(range(2)))
    app(cloud)(event(newest))
    before = history(cloud)

    app(cloud)(event(newest))
    assert history(cloud) == before

    late = put(cloud, 1, checkov(range(9)))
    app(cloud)(event(late))
    app(cloud)(event(late))

    added = [json.loads(item) for item in set(history(cloud)) - set(before)]
    assert [(item["SK"]["S"], item["outcome"]["S"]) for item in added] == [("R#0001-0000000001-0001", "late")]


def scan_counts(cloud: Cloud, table: str = TABLE) -> dict[int, int | None]:
    """The stored finding count of each recorded scan, by run."""
    records = [item for item in items(cloud, table) if item["SK"]["S"].startswith("R#")]
    found = {item["SK"]["S"]: item["findings_count"] for item in records}
    return {int(key.split("-")[1]): int(value["N"]) if "N" in value else None for key, value in found.items()}


def test_each_scan_keeps_how_many_findings_its_report_has(cloud: Cloud) -> None:
    newest = put(cloud, 2, checkov(range(3)))
    app(cloud)(event(newest))
    app(cloud)(event(newest))  # repeated: the record stays
    app(cloud)(event(put(cloud, 3, checkov(range(0)))))
    app(cloud)(event(put(cloud, 4, b"not a gzip")))
    app(cloud)(event(put(cloud, 1, checkov(range(2)))))  # late

    assert scan_counts(cloud) == {1: 2, 2: 3, 3: 0, 4: None}
    assert state(cloud)["last_scan"]["M"]["findings_count"] == {"NULL": True}


def test_the_state_keeps_the_rules_of_the_last_checkov_scan_that_was_processed(cloud: Cloud) -> None:
    app(cloud)(event(put(cloud, 1, checkov(range(1), rules_run=["SC-B", "SC-A"]))))
    app(cloud)(event(put(cloud, 2, b"not a gzip")))

    assert state(cloud)["rules_run"]["L"] == [{"S": "SC-A"}, {"S": "SC-B"}]


def test_a_resumed_scan_keeps_the_count_of_its_whole_report(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)
    app(cloud)(event(put(cloud, 1, checkov(range(4)))))

    def stop_at_the_second(call: int, send: Callable[[], Any]) -> Any:
        if call == 2:
            raise ClientError({"Error": {"Code": "InternalServerError"}}, "TransactWriteItems")
        return send()

    second = put(cloud, 2, checkov(range(2, 8)))
    with pytest.raises(ProcessingFailedError):
        app(cloud, Client(cloud.table, stop_at_the_second))(event(second))
    assert scan_counts(cloud) == {1: 4}

    app(cloud)(event(second))

    assert scan_counts(cloud) == {1: 4, 2: 6}


def test_two_rows_that_are_one_vulnerability_count_once(cloud: Cloud) -> None:
    report = SAMPLES[Tool.PIP_AUDIT]
    row = report["findings"][0]
    again = row | {"id": row["aliases"][0], "aliases": [row["id"]]}

    app(cloud)(event(put(cloud, 1, report | {"findings": [row, again]}, Tool.PIP_AUDIT)))

    assert scan_counts(cloud) == {1: 1}


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (gzip.compress(failed_mark(Tool.CHECKOV, FailureReason.TOO_LARGE)), "too_large"),
        (b"not a gzip", "bad_gzip"),
        (gzip.compress(b"not json"), "bad_json"),
        (gzip.compress(b"{}"), "bad_schema"),
        # Nothing in the targets, and the repository does not allow it.
        (gzip.compress(json.dumps(checkov(range(0), targets=[])).encode()), "empty_scope"),
    ],
)
def test_a_failed_or_unreadable_report_is_a_failed_scan(cloud: Cloud, body: bytes, reason: str) -> None:
    app(cloud)(event(put(cloud, 1, checkov(range(2)))))

    app(cloud)(event(put(cloud, 2, body)))

    assert statuses(cloud) == {"open": 2}
    assert totals(cloud) == {"high": 2}
    last = state(cloud)["last_scan"]["M"]
    assert (last["outcome"], last["reason"]) == ({"S": "failed"}, {"S": reason})
    assert state(cloud)["last_success_at"] == {"S": (NOW + timedelta(days=1)).isoformat()}


@pytest.mark.parametrize(
    ("module", "limit"),
    [(gitleaks_tool, "MAX_LEAK_COMMITS"), (identity, "MAX_COMPARISONS")],
    ids=["reading", "pairing"],
)
def test_a_report_over_a_limit_of_the_processing_is_a_failed_scan(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch, module: object, limit: str
) -> None:
    app(cloud)(event(put(cloud, 1, gitleaks(range(2)), Tool.GITLEAKS)))
    monkeypatch.setattr(module, limit, 0)

    app(cloud)(event(put(cloud, 2, gitleaks(range(2)), Tool.GITLEAKS)))

    assert statuses(cloud) == {"open": 2}
    last = state(cloud, Tool.GITLEAKS)["last_scan"]["M"]
    assert (last["outcome"], last["reason"]) == ({"S": "failed"}, {"S": "too_large"})


@pytest.mark.parametrize(
    ("repository", "allowed", "outcome"),
    [(REPOSITORY, True, "processed"), (REPOSITORY, False, "failed"), ("11", False, "failed")],
    ids=["allowed", "not-allowed", "out-of-the-list"],
)
def test_an_empty_scan_counts_only_where_the_list_allows_it(
    cloud: Cloud, tmp_path: Path, repository: str, allowed: bool, outcome: str
) -> None:
    listed = json.loads((ROOT / "tests/data/repositories.json").read_bytes())
    for entry in listed["repositories"]:
        entry["allow_empty"] = ["checkov"] if allowed else []
    (tmp_path / "list.json").write_text(json.dumps(listed))
    environ = ENVIRON | {"REGISTRY_FILE": str(tmp_path / "list.json")}
    found = build(environ, S3ReportStore(cloud.s3, BUCKET), DynamoHistory(cloud.table, TABLE))
    empty = checkov(range(0), targets=[])

    found(event(put(cloud, 1, empty, repository=repository)))

    assert state(cloud, repository=repository)["last_scan"]["M"]["outcome"] == {"S": outcome}


def test_a_finding_too_large_for_the_table_fails_the_scan_and_blocks_nothing(cloud: Cloud) -> None:
    row = SAMPLES[Tool.PIP_AUDIT]["findings"][0]
    huge = SAMPLES[Tool.PIP_AUDIT] | {"findings": [row | {"fix_versions": [f"{n:0>200}" for n in range(2500)]}]}

    app(cloud)(event(put(cloud, 1, SAMPLES[Tool.PIP_AUDIT], Tool.PIP_AUDIT)))
    opened = statuses(cloud)

    app(cloud)(event(put(cloud, 2, huge, Tool.PIP_AUDIT)))

    assert statuses(cloud) == opened
    found = state(cloud, Tool.PIP_AUDIT)
    assert found["last_scan"]["M"]["reason"] == {"S": "too_large"}
    assert scan_counts(cloud) == {1: 2, 2: None}
    assert found["last_success_at"] == {"S": (NOW + timedelta(days=1)).isoformat()}


@pytest.mark.parametrize("code", ["TransactionConflict", "ThrottlingError"])
def test_a_cancelled_transaction(cloud: Cloud, code: str) -> None:
    def cancel(call: int, send: Callable[[], Any]) -> Any:
        error: Any = {"Error": {"Code": "TransactionCanceledException"}, "CancellationReasons": [{"Code": code}]}
        raise ClientError(error, "TransactWriteItems")

    client = Client(cloud.table, cancel)

    with pytest.raises(ProcessingFailedError):
        app(cloud, client)(event(put(cloud, 1, checkov(range(1)))))

    # A conflict is calculated again, a limited number of times; anything else goes back to the event source.
    assert len(client.transactions) == (MAX_ATTEMPTS if code == "TransactionConflict" else 1)


def test_a_record_that_fails_is_reported_after_the_others(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    good = put(cloud, 1, checkov(range(1)))
    missing = f"reports/{REPOSITORY}/checkov/0001-0000000009-0001.json.gz"

    with pytest.raises(ProcessingFailedError):
        app(cloud)(event(missing, "summary/sample.txt", good))

    assert statuses(cloud) == {"open": 1}
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [line.get("error") for line in lines] == ["StoreUnavailableError", "UnknownKeyError", None]
    assert lines[-1].keys() == {"time", "level", "event", "repository_id", "tool", "run", "result", "changes"}
    assert "Sample" not in json.dumps(lines)


@pytest.mark.parametrize("wrong", [{}, {"Records": [{"eventSource": "aws:sqs"}]}])
def test_an_event_that_is_not_of_s3_is_never_silent(cloud: Cloud, wrong: object) -> None:
    with pytest.raises(ProcessingFailedError):
        app(cloud)(wrong)


def test_with_a_wrong_configuration_every_event_fails(capsys: pytest.CaptureFixture[str]) -> None:
    broken = build({"REPORTS_BUCKET": BUCKET})

    with pytest.raises(Exception, match="HISTORY_TABLE"):
        broken(event())

    assert json.loads(capsys.readouterr().out)["variable"] == "HISTORY_TABLE"


def test_the_handler_is_wired_from_the_environment(monkeypatch: pytest.MonkeyPatch, cloud: Cloud) -> None:
    for name, value in ENVIRON.items():
        monkeypatch.setenv(name, value)
    handler = importlib.import_module("services.process.handler")

    handler.lambda_handler(event(put(cloud, 1, checkov(range(1)))), None)

    assert statuses(cloud) == {"open": 1}
    config = create_client().meta.config
    assert (config.connect_timeout, config.read_timeout, config.retries["total_max_attempts"]) == (2, 5, 3)
