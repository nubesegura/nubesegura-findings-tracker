"""The reader of the Security Hub report against the S3 and DynamoDB of moto (design of spec 006, checks 3, 4, 6 and
8). moto never answers `TransactionConflict`, throttling or a denial: those answers are injected."""

import importlib
import io
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from moto import mock_aws

from findings_tracker.adapters import sechub_reports, sechub_table
from findings_tracker.adapters.sechub_reports import S3SechubReports
from findings_tracker.adapters.sechub_table import DynamoSechub
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.config.settings import ConfigurationError
from findings_tracker.domain.sechub_accounts import AccountState, summarize
from findings_tracker.domain.sechub_report import MAX_LIST_BYTES, Reason, SechubError, parse_list
from findings_tracker.domain.sechub_rules import EventType, SourceState, Status
from services.sechub.app import App, ReadingFailedError, build

SAMPLES = Path(__file__).parents[2] / "samples/sechub"
BUCKET, TABLE = "sample-bucket", "sample-sechub"
ENVIRON = {"SECURITY_HUB_SOURCE": "on", "SECHUB_TABLE": TABLE, "SOURCE_BUCKET": BUCKET}
NOW = datetime(2026, 1, 31, tzinfo=UTC)
RUNS = [f"2026010{n}T110000Z-0000000{n}" for n in range(1, 5)]
R1, R2, R3, R4 = RUNS
LEAKY_MESSAGE = "arn:demo:iam::000000000000:role/demo-secret"


def key(run_id: str) -> str:
    return f"detail/{run_id[:4]}-{run_id[4:6]}-{run_id[6:8]}/{run_id}.json"


def listing(*runs: str) -> bytes:
    reports = [{"date": f"{run[:4]}-{run[4:6]}-{run[6:8]}", "run_id": run} for run in runs]
    return json.dumps({"schema_version": 1, "reports": reports}).encode()


def aws_error(code: str, status: int) -> ClientError:
    response: Any = {"Error": {"Code": code, "Message": LEAKY_MESSAGE}, "ResponseMetadata": {"HTTPStatusCode": status}}
    return ClientError(response, "Operation")


class Hooked:
    """A client of moto that runs a hook around each transaction, numbered from 1."""

    def __init__(self, client: Any, before: Callable[[int], None] | None = None, after: int = 0) -> None:
        self._client, self._before, self._after = client, before, after
        self.writes = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def transact_write_items(self, **request: Any) -> None:
        self.writes += 1
        if self._before:
            self._before(self.writes)
        self._client.transact_write_items(**request)
        if self.writes == self._after:
            # The transaction was applied and its answer was lost.
            raise ReadTimeoutError(endpoint_url="demo")


class Cloud:
    def __init__(self) -> None:
        self.s3 = boto3.client("s3")
        self.s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": "us-east-2"})
        self.table = sechub_table.create_client()
        self.create_table()

    def create_table(self) -> None:
        self.table.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in ("PK", "SK")],
            KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
        )

    def reset(self) -> None:
        self.table.delete_table(TableName=TABLE)
        self.create_table()

    def put(self, name: str, body: bytes) -> None:
        self.s3.put_object(Bucket=BUCKET, Key=name, Body=body)

    def publish(self, *runs: str) -> None:
        """The samples of those days, and a list that names them."""
        for run in runs:
            self.put(key(run), (SAMPLES / f"day{run[-1]}.json").read_bytes())
        self.put(sechub_reports.LIST_KEY, listing(*runs))

    def app(self, client: Any = None) -> App:
        store = DynamoSechub(client or self.table, TABLE, sleep=lambda _: None)
        return build(ENVIRON, S3SechubReports(self.s3, BUCKET), store, lambda: NOW)

    def read(self, client: Any = None, remaining: int = 300_000) -> None:
        self.app(client)(lambda: remaining)

    def fails(self, client: Any = None) -> None:
        with pytest.raises(ReadingFailedError):
            self.read(client)

    @property
    def store(self) -> DynamoSechub:
        return DynamoSechub(self.table, TABLE)

    def history(self) -> dict[str, tuple[Any, ...]]:
        """What does not depend on random identifiers: each finding with its state and its events."""
        history = {}
        for finding in self.store.findings():
            found = self.store.finding(finding.finding_id)
            assert found is not None
            events = tuple((e.type.value, e.run_id, e.number, e.cause) for e in found[1])
            history[str(finding.identity)] = (finding.status, finding.paused, finding.written_by, events)
        return history

    def accounts(self) -> list[tuple[str, datetime, int]]:
        return [(a.account_id, a.last_report_at, a.controls_not_evaluated) for a in self.store.accounts()]


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> Iterator[Cloud]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    with mock_aws():
        yield Cloud()


@pytest.fixture
def small_transactions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Room for one finding with its account and events: every finding is a step where a reading can stop."""
    monkeypatch.setattr(sechub_table, "MAX_CHANGE_ACTIONS", 4)


def test_the_published_days_are_processed_once(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    cloud.publish(*RUNS)
    cloud.read()
    history, state = cloud.history(), cloud.store.source()
    assert (state.last_run_id, state.pending, state.failure) == (R4, None, None)
    assert history
    cloud.read()
    assert (cloud.history(), cloud.store.source()) == (history, state)
    logged = capsys.readouterr().out
    assert [json.loads(line)["result"] for line in logged.splitlines()] == ["processed"] * 4 + ["up_to_date"]
    for finding in cloud.store.findings():
        for text in (finding.identity.account_id, finding.account_name, finding.resource_id, finding.repo_name):
            assert text is None or text not in logged
        assert cloud.store.finding(finding.finding_id)[0] == finding  # type: ignore[index]
    assert cloud.store.finding("demo-unknown") is None


@pytest.mark.parametrize("lost_answer", [False, True])
def test_a_reading_stopped_at_any_write_ends_as_one_that_did_not_stop(
    cloud: Cloud, small_transactions: None, lost_answer: bool
) -> None:
    cloud.publish(R1, R2, R3, R4)
    clean = Hooked(cloud.table)
    cloud.read(clean)
    expected = cloud.history(), cloud.accounts(), cloud.store.source().last_run_id
    assert clean.writes > 12
    for stop in range(1, clean.writes + 1):
        cloud.reset()

        def before(number: int, stop: int = stop) -> None:
            if number == stop and not lost_answer:
                raise aws_error("InternalServerError", 500)

        cloud.fails(Hooked(cloud.table, before, after=stop if lost_answer else 0))
        for finding in cloud.store.findings():
            # No finding is ever stored without its account and its events.
            assert finding.identity.account_id in {a.account_id for a in cloud.store.accounts()}
            assert cloud.store.finding(finding.finding_id)
        cloud.read()
        assert (cloud.history(), cloud.accounts(), cloud.store.source().last_run_id) == expected, stop


def test_more_accounts_than_one_transaction_holds_survive_a_stop(cloud: Cloud) -> None:
    loaded = json.loads((SAMPLES / "day1.json").read_bytes())
    ids = [f"{number:012}" for number in range(1, 96)]
    loaded["findings"] = [loaded["findings"][0] | {"account_id": account} for account in ids]
    loaded["coverage"] = [loaded["coverage"][0] | {"account_id": account} for account in ids]
    cloud.put(sechub_reports.LIST_KEY, listing(R1, R2))
    second = loaded | {"run_id": R2, "generated_at": "2026-01-02T11:00:05Z"}
    cloud.put(key(R1), json.dumps(loaded).encode())
    cloud.put(key(R2), json.dumps(second).encode())
    clean = Hooked(cloud.table)
    cloud.read(clean)
    expected = cloud.accounts(), sorted(finding[0] for finding in cloud.history().values())
    assert len(expected[0]) == len(ids)
    cloud.reset()

    def before(number: int) -> None:
        if number == clean.writes:  # between the two transactions of the closing of the second report
            raise aws_error("InternalServerError", 500)

    cloud.fails(Hooked(cloud.table, before))
    assert cloud.store.source().pending == R2
    cloud.read()
    assert (cloud.accounts(), sorted(finding[0] for finding in cloud.history().values())) == expected
    assert cloud.store.source().pending is None


def test_a_new_account_is_never_shown_without_its_open_findings(cloud: Cloud, small_transactions: None) -> None:
    cloud.publish(R1)

    def before(number: int) -> None:
        for account in cloud.store.accounts():
            summary = summarize(account, cloud.store.findings(), cloud.store.source())
            assert summary.state is AccountState.WITH_FINDINGS

    cloud.read(Hooked(cloud.table, before))
    assert cloud.accounts()


def test_a_denied_report_is_never_applied_after_a_later_one(cloud: Cloud, small_transactions: None) -> None:
    cloud.publish(R1, R2)
    cloud.s3.delete_object(Bucket=BUCKET, Key=key(R1))

    def before(number: int) -> None:
        if number == 4:  # after the failed reading of R1, the reservation of R2 and one finding
            raise aws_error("InternalServerError", 500)

    cloud.fails(Hooked(cloud.table, before))
    state = cloud.store.source()
    assert (state.pending, state.last_run_id) == (R2, None)
    assert state.failure is not None and (state.failure.run_id, state.failure.reason) == (R1, Reason.UNREADABLE)
    cloud.publish(R1, R2)
    cloud.read()
    assert cloud.store.source().last_run_id == R2
    assert all(event[1] == R2 for found in cloud.history().values() for event in found[3])


def test_a_reserved_report_that_leaves_the_list_does_not_block(cloud: Cloud, small_transactions: None) -> None:
    cloud.publish(R1)
    cloud.read()
    cloud.publish(R1, R2)

    def before(number: int) -> None:
        if number == 3:
            raise aws_error("InternalServerError", 500)

    cloud.fails(Hooked(cloud.table, before))
    cloud.publish(R1, R3)
    cloud.read()
    state = cloud.store.source()
    assert (state.last_run_id, state.pending) == (R3, None)
    for _, paused, _, events in cloud.history().values():
        assert paused >= 0 and len(events) == len({event[:3] for event in events})


@pytest.mark.parametrize("first_of", [R1, R2])
def test_two_readers_with_different_lists_end_with_the_later_report(
    cloud: Cloud, small_transactions: None, first_of: str
) -> None:
    second_of = R2 if first_of == R1 else R1
    cloud.publish(R1, R2)
    cloud.publish(R2)
    cloud.read()
    alone = {identity: found[0] for identity, found in cloud.history().items()}
    for step in count(1):
        cloud.reset()
        cloud.put(sechub_reports.LIST_KEY, listing(first_of))
        ran: list[bool] = []

        def before(number: int, step: int = step, ran: list[bool] = ran) -> None:
            if number == step:
                ran.append(True)
                cloud.put(sechub_reports.LIST_KEY, listing(second_of))
                cloud.read()

        cloud.read(Hooked(cloud.table, before))
        if not ran:
            break
        cloud.put(sechub_reports.LIST_KEY, listing(R2))
        cloud.read()
        state = cloud.store.source()
        assert (state.last_run_id, state.pending) == (R2, None), step
        history = cloud.history()
        assert {identity: history[identity][0] for identity in alone} == alone, step
        for _, paused, _, events in history.values():
            assert paused >= 0 and len(events) == len({event[:3] for event in events})
            assert [event[1] for event in events] == sorted(event[1] for event in events)


def test_a_late_failed_reading_does_not_move_the_mark_back(cloud: Cloud) -> None:
    cloud.publish(R1)
    cloud.s3.delete_object(Bucket=BUCKET, Key=key(R1))

    def before(number: int) -> None:
        cloud.publish(R1, R2)
        cloud.read()

    late = Hooked(cloud.table, before)
    cloud.read(late)  # its write is refused: it stops without an error
    state = cloud.store.source()
    assert (late.writes, state.last_run_id, state.failure) == (1, R2, None)


@pytest.mark.parametrize(
    ("sample", "reason"),
    [
        ("rejected-not-json", Reason.NOT_VALID),
        ("rejected-extra-field", Reason.NOT_VALID),
        ("rejected-other-link", Reason.NOT_VALID),
        ("rejected-no-findings", Reason.NO_FINDINGS),
        ("rejected-unknown-version", Reason.UNKNOWN_VERSION),
    ],
)
def test_a_report_that_cannot_be_used_changes_no_finding(cloud: Cloud, sample: str, reason: Reason) -> None:
    cloud.put(key(R1), (SAMPLES / f"{sample}.json").read_bytes())
    cloud.put(sechub_reports.LIST_KEY, listing(R1))
    cloud.fails()
    state = cloud.store.source()
    assert state.failure is not None and (state.failure.reason, state.failure.run_id) == (reason, R1)
    assert (state.last_run_id, state.pending, cloud.store.findings()) == (None, None, [])
    cloud.publish(R1)  # tried again while no later one was reserved
    cloud.read()
    assert cloud.store.source().last_run_id == R1


def test_a_failed_list_is_recorded_until_it_is_read_again(cloud: Cloud) -> None:
    cloud.publish(R1)
    cloud.read()
    history = cloud.history()
    for body, reason in ((None, Reason.UNREADABLE), (b"{}", Reason.NOT_VALID)):
        if body is None:
            cloud.s3.delete_object(Bucket=BUCKET, Key=sechub_reports.LIST_KEY)
        else:
            cloud.put(sechub_reports.LIST_KEY, body)
        cloud.fails()
        failure = cloud.store.source().failure
        assert failure is not None and (failure.reason, failure.run_id, failure.at) == (reason, None, NOW)
    cloud.publish(R1)
    cloud.read()
    assert (cloud.store.source().failure, cloud.history()) == (None, history)


def test_temporary_faults_pass_no_report(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    cloud.publish(R1)

    class Faulty:
        def __init__(self, error: Exception) -> None:
            self.error = error

        def get_object(self, **request: Any) -> Any:
            if request["Key"] != sechub_reports.LIST_KEY:
                raise self.error
            return cloud.s3.get_object(**request)

    faults = (
        aws_error("SlowDown", 503),
        aws_error("RequestTimeout", 400),
        ReadTimeoutError(endpoint_url=LEAKY_MESSAGE),
    )
    for error in faults:
        app = build(ENVIRON, S3SechubReports(Faulty(error), BUCKET), cloud.store, lambda: NOW)
        with pytest.raises(ReadingFailedError) as raised:
            app(lambda: 300_000)
        assert raised.value.__context__ is None and not str(raised.value)
    assert cloud.store.source() == SourceState()
    assert LEAKY_MESSAGE not in capsys.readouterr().out


def test_with_little_time_left_no_report_is_started(cloud: Cloud) -> None:
    cloud.publish(R1)
    cloud.read(remaining=59_999)
    assert cloud.store.source() == SourceState()


def test_a_conflict_is_retried_and_a_lasting_one_is_a_fault(cloud: Cloud) -> None:
    cloud.publish(R1)

    def conflict(times: int) -> Hooked:
        def before(number: int) -> None:
            if number <= times:
                error = aws_error("TransactionCanceledException", 400)
                error.response["CancellationReasons"] = [{"Code": "TransactionConflict"}]
                raise error

        return Hooked(cloud.table, before)

    cloud.fails(conflict(sechub_table.MAX_CONFLICT_ATTEMPTS))
    assert cloud.store.source() == SourceState()
    cloud.read(conflict(sechub_table.MAX_CONFLICT_ATTEMPTS - 1))
    assert cloud.store.source().last_run_id == R1


def test_a_finding_that_is_not_as_it_was_read_is_a_fault_and_not_another_reading(cloud: Cloud) -> None:
    cloud.publish(R1)
    cloud.read()
    cloud.publish(R1, R2)

    def before(number: int) -> None:
        if number == 2:  # between the reading of the findings and their write
            for finding in cloud.store.findings():
                cloud.table.update_item(
                    TableName=TABLE,
                    Key={"PK": {"S": "FINDING"}, "SK": {"S": str(finding.identity)}},
                    UpdateExpression="SET written_by = :other",
                    ExpressionAttributeValues={":other": {"S": "demo-other"}},
                )

    cloud.fails(Hooked(cloud.table, before))
    assert cloud.store.source().last_run_id == R1


def test_a_table_that_does_not_answer(cloud: Cloud, capsys: pytest.CaptureFixture[str]) -> None:
    cloud.table.delete_table(TableName=TABLE)
    cloud.publish(R1)
    cloud.fails()
    assert json.loads(capsys.readouterr().out)["error"] == "StoreUnavailableError"
    for operation in (cloud.store.source, cloud.store.findings, lambda: cloud.store.save_source(SourceState(1))):
        with pytest.raises(StoreUnavailableError):
            operation()


@pytest.mark.parametrize(
    ("code", "status"), [("AccessDenied", 403), ("NoSuchKey", 404), ("KMS.DisabledException", 400)]
)
def test_absence_and_denial_are_unreadable(code: str, status: int) -> None:
    class Denied:
        def get_object(self, **request: Any) -> Any:
            raise aws_error(code, status)

    with pytest.raises(SechubError) as raised:
        S3SechubReports(Denied(), BUCKET).listing()
    assert raised.value.reason is Reason.UNREADABLE


@pytest.mark.parametrize("declared", [MAX_LIST_BYTES + 1, 10])
def test_the_size_is_checked_before_and_while_reading(declared: int) -> None:
    body = io.BytesIO(bytes(MAX_LIST_BYTES + 100))

    class Big:
        def get_object(self, **request: Any) -> Any:
            return {"Body": body, "ContentLength": declared}

    body.close = lambda: None  # type: ignore[method-assign]
    with pytest.raises(SechubError) as raised:
        S3SechubReports(Big(), BUCKET).listing()
    assert raised.value.reason is Reason.TOO_LARGE
    assert body.tell() == (0 if declared > MAX_LIST_BYTES else MAX_LIST_BYTES + 1)


def test_a_file_out_of_the_list_is_not_seen(cloud: Cloud) -> None:
    cloud.publish(R1, R2)
    cloud.put(sechub_reports.LIST_KEY, listing(R1))
    cloud.read()
    assert cloud.store.source().last_run_id == R1
    assert len(parse_list(listing(R1), now=NOW)) == 1
    assert {f.status for f in cloud.store.findings()} <= {Status.OPEN, Status.SUPPRESSED}
    assert EventType.SOLVED.value not in {e[0] for found in cloud.history().values() for e in found[3]}


@pytest.mark.parametrize("value", ["off", "", "ON"])
def test_with_the_source_off_nothing_is_called(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    def no_client(*args: object, **kwargs: object) -> None:
        raise AssertionError("a client was created")

    monkeypatch.setattr(boto3, "client", no_client)
    for name, variable in ENVIRON.items():
        monkeypatch.setenv(name, variable)
    monkeypatch.setenv("SECURITY_HUB_SOURCE", value)
    handler = importlib.import_module("services.sechub.handler")
    importlib.reload(handler)

    class Context:
        def get_remaining_time_in_millis(self) -> int:
            return 300_000

    handler.lambda_handler({}, Context())
    assert json.loads(capsys.readouterr().out)["result"] == "off"


def test_a_missing_variable_fails_every_reading_by_its_name() -> None:
    app = build({"SECURITY_HUB_SOURCE": "on", "SECHUB_TABLE": TABLE})
    with pytest.raises(ConfigurationError, match="SOURCE_BUCKET"):
        app(lambda: 300_000)
