"""The table of the Security Hub history (design of spec 006, section 2). Nothing is ever deleted.

Every write is a transaction whose first action names the version of the state of the source: a reading that another one
overtook writes nothing more. An event is written only if it does not exist, and a finding only over the report that
was read.
"""

import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict
from datetime import datetime
from typing import Any

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.collect_sechub import SupersededError, Write
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.sechub_accounts import Account
from findings_tracker.domain.sechub_report import Reason, SechubSeverity
from findings_tracker.domain.sechub_rules import (
    Cause,
    Event,
    EventType,
    FailedReading,
    Finding,
    Identity,
    SourceState,
    Status,
)

CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 5
MAX_ATTEMPTS = 3
# A transaction admits 100 actions: the check of the state is one more. No item of this table comes near its limits.
MAX_CHANGE_ACTIONS = 90
# Attempts of a transaction that met another one on the same item.
MAX_CONFLICT_ATTEMPTS = 3
CONFLICT_PAUSE_SECONDS = 0.2
_TIMES = ("first_seen", "opened_at", "open_since", "suppressed_since", "not_evaluated_since", "solved_at", "last_seen")

Item = dict[str, Any]
_serializer = TypeSerializer()
_deserializer = TypeDeserializer()


def create_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )
    return boto3.client("dynamodb", config=config)


def _wire(values: Mapping[str, object]) -> Item:
    return {name: _serializer.serialize(value) for name, value in values.items()}


def _plain(item: Item) -> dict[str, Any]:
    return {name: _deserializer.deserialize(value) for name, value in item.items()}


def _time(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _when(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _state_key() -> Item:
    return _wire({"PK": "STATE", "SK": "SECHUB"})


def _state_values(state: SourceState) -> dict[str, object]:
    failure = state.failure
    return {
        "version": state.version,
        "pending": state.pending,
        "last_run_id": state.last_run_id,
        "last_report_at": _time(state.last_report_at),
        "failure": {"reason": failure.reason.value, "at": _time(failure.at), "run_id": failure.run_id}
        if failure
        else None,
    }


def _read_state(values: Mapping[str, Any]) -> SourceState:
    failure = values["failure"]
    return SourceState(
        version=int(values["version"]),
        pending=values["pending"],
        last_run_id=values["last_run_id"],
        last_report_at=_when(values["last_report_at"]),
        failure=FailedReading(Reason(failure["reason"]), datetime.fromisoformat(failure["at"]), failure["run_id"])
        if failure
        else None,
    )


def _account_item(account: Account) -> Item:
    values = asdict(account) | {"last_report_at": _time(account.last_report_at)}
    return _wire(values | {"PK": "STATE", "SK": f"A#{account.account_id}"})


def _read_account(values: Mapping[str, Any]) -> Account:
    return Account(
        values["account_id"],
        values["name"],
        values["ref"],
        datetime.fromisoformat(values["last_report_at"]),
        int(values["controls_not_evaluated"]),
    )


def _finding_item(finding: Finding) -> Item:
    values = asdict(finding)
    values |= values.pop("identity")
    values |= {name: _time(values[name]) for name in _TIMES}
    values |= {"status": finding.status.value, "severity": finding.severity.value}
    return _wire(values | {"PK": "FINDING", "SK": str(finding.identity)})


def _read_finding(values: Mapping[str, Any]) -> Finding:
    return Finding(
        finding_id=values["finding_id"],
        identity=Identity(values["account_id"], values["region"], values["control_id"], values["resource_sha256"]),
        status=Status(values["status"]),
        severity=SechubSeverity(values["severity"]),
        title=values["title"],
        account_name=values["account_name"],
        resource_id=values["resource_id"],
        resource_type=values["resource_type"],
        repo_name=values["repo_name"],
        remediation_url=values["remediation_url"],
        first_seen=datetime.fromisoformat(values["first_seen"]),
        opened_at=datetime.fromisoformat(values["opened_at"]),
        open_since=datetime.fromisoformat(values["open_since"]),
        written_by=values["written_by"],
        paused=int(values["paused"]),
        suppressed_since=_when(values["suppressed_since"]),
        not_evaluated_since=_when(values["not_evaluated_since"]),
        solved_at=_when(values["solved_at"]),
        last_seen=_when(values["last_seen"]),
    )


def _event_item(event: Event) -> Item:
    return _wire(
        {
            "PK": f"F#{event.finding_id}",
            "SK": f"E#{event.run_id}#{event.number}#{event.type}",
            "finding_sk": str(event.identity),
            "at": _time(event.at),
            "cause": event.cause and event.cause.value,
        }
    )


def _read_event(finding_id: str, identity: Identity, values: Mapping[str, Any]) -> Event:
    _, run_id, number, type_ = values["SK"].split("#")
    cause = Cause(values["cause"]) if values["cause"] else None
    at = datetime.fromisoformat(values["at"])
    return Event(finding_id, identity, EventType(type_), at, run_id, int(number), cause)


class DynamoSechub:
    def __init__(self, client: Any, table: str, sleep: Callable[[float], None] = time.sleep) -> None:
        self._client = client
        self._table = table
        self._sleep = sleep

    def source(self) -> SourceState:
        values = self._item(_state_key())
        return _read_state(values) if values else SourceState()

    def accounts(self) -> list[Account]:
        return [_read_account(values) for values in self._query("STATE", "A#")]

    def findings(self) -> list[Finding]:
        """Every finding, solved ones included."""
        return [_read_finding(values) for values in self._query("FINDING", "1#")]

    def finding(self, finding_id: str) -> tuple[Finding, list[Event]] | None:
        """One finding and its events, oldest first."""
        events = list(self._query(f"F#{finding_id}", "E#"))
        if not events:
            return None
        values = self._item(_wire({"PK": "FINDING", "SK": events[0]["finding_sk"]}))
        if values is None:
            return None
        finding = _read_finding(values)
        return finding, [_read_event(finding_id, finding.identity, each) for each in events]

    def save_source(self, state: SourceState) -> None:
        self._transact([self._state_put(state)])

    def write_findings(self, version: int, writes: Sequence[Write]) -> None:
        self._write(version, [self._group(write) for write in writes], None)

    def close(self, state: SourceState, accounts: Sequence[Account]) -> None:
        groups = [[self._put(_account_item(account))] for account in accounts]
        self._write(state.version - 1, groups, self._state_put(state))

    def _write(self, version: int, groups: Sequence[list[Item]], closing: Item | None) -> None:
        """As many groups in each transaction as fit, never one cut in two. `closing` goes with the last ones, in the
        place of the check of the state."""
        chunks: list[list[Item]] = [[]]
        for group in groups:
            if len(chunks[-1]) + len(group) > MAX_CHANGE_ACTIONS:
                chunks.append([])
            chunks[-1].extend(group)
        for number, chunk in enumerate(chunks, start=1):
            if closing and number == len(chunks):
                self._transact([closing, *chunk])
            elif chunk:
                self._transact([self._check(version), *chunk])

    def _group(self, write: Write) -> list[Item]:
        change = write.change
        put = self._put(_finding_item(change.finding))
        if change.previous:
            put["Put"]["ConditionExpression"] = "written_by = :previous"
            put["Put"]["ExpressionAttributeValues"] = _wire({":previous": change.previous.written_by})
        else:
            put["Put"]["ConditionExpression"] = "attribute_not_exists(PK)"
        events = [self._new(_event_item(event)) for event in change.events]
        account = [self._put(_account_item(write.account))] if write.account else []
        return [*account, put, *events]

    def _put(self, item: Item) -> Item:
        return {"Put": {"TableName": self._table, "Item": item}}

    def _new(self, item: Item) -> Item:
        return {"Put": {"TableName": self._table, "Item": item, "ConditionExpression": "attribute_not_exists(PK)"}}

    def _version_is(self, version: int) -> Item:
        return {
            "ConditionExpression": "#version = :version",
            "ExpressionAttributeNames": {"#version": "version"},
            "ExpressionAttributeValues": _wire({":version": version}),
        }

    def _check(self, version: int) -> Item:
        return {"ConditionCheck": {"TableName": self._table, "Key": _state_key(), **self._version_is(version)}}

    def _state_put(self, state: SourceState) -> Item:
        item = _state_key() | _wire(_state_values(state))
        if state.version == 1:
            return self._new(item)
        return {"Put": {"TableName": self._table, "Item": item, **self._version_is(state.version - 1)}}

    def _transact(self, actions: list[Item]) -> None:
        """The first action is the one about the state: only its condition says that another reading went ahead."""
        for attempt in range(1, MAX_CONFLICT_ATTEMPTS + 1):
            try:
                self._client.transact_write_items(TransactItems=actions)
                return
            except ClientError as error:
                codes = [reason.get("Code") for reason in error.response.get("CancellationReasons", [])]
                if codes and codes[0] == "ConditionalCheckFailed":
                    raise SupersededError from None
                if set(codes) - {"None"} != {"TransactionConflict"} or attempt == MAX_CONFLICT_ATTEMPTS:
                    raise StoreUnavailableError from error
            except BotoCoreError as error:
                raise StoreUnavailableError from error
            self._sleep(CONFLICT_PAUSE_SECONDS * attempt)

    def _item(self, key: Item) -> dict[str, Any] | None:
        try:
            found = self._client.get_item(TableName=self._table, Key=key, ConsistentRead=True)
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        return _plain(found["Item"]) if "Item" in found else None

    def _query(self, partition: str, prefix: str) -> Iterator[dict[str, Any]]:
        try:
            pages = self._client.get_paginator("query").paginate(
                TableName=self._table,
                KeyConditionExpression="PK = :pk AND begins_with(SK, :prefix)",
                ExpressionAttributeValues=_wire({":pk": partition, ":prefix": prefix}),
                ConsistentRead=True,
            )
            for page in pages:
                yield from map(_plain, page["Items"])
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
