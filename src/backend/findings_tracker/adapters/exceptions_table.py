"""The table of exceptions (design 2.1): one partition, read with consistent queries. The items of a repository share
the prefix of their sort key. A write is one conditional attempt (`ExceptionsWriter`)."""

from collections.abc import Callable, Mapping
from datetime import date, datetime
from typing import Any

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.manage_exceptions import ConditionFailedError, RejectedError
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.coverage import match_of, values_of
from findings_tracker.domain.exception_record import Action, ExceptionRecord, RecordType, Revision

PARTITION = "EXCEPTIONS"
CONNECT_TIMEOUT_SECONDS = 1
READ_TIMEOUT_SECONDS = 2
_serializer = TypeSerializer()
_deserializer = TypeDeserializer()


def _day(value: str | None) -> date | None:
    return date.fromisoformat(value) if value else None


def _when(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def item_of(record: ExceptionRecord) -> dict[str, Any]:
    """The item as DynamoDB takes it; an absent date is no attribute, as the conditions of a write expect."""
    values: dict[str, object] = {
        "PK": PARTITION,
        "SK": record.key,
        "id": record.id,
        "repository_id": record.repository_id,
        "type": record.type.value,
        "scope": values_of(record.scope),
        "reason": record.reason,
        "created_at": record.created_at.isoformat(),
        "created_by": record.created_by,
        "version": record.version,
        "changes": [
            {
                "at": each.at.isoformat(),
                "action": each.action.value,
                "last_day": each.last_day.isoformat() if each.last_day else None,
            }
            for each in record.changes
        ],
    }
    optional: dict[str, str | None] = {
        "last_day": record.last_day.isoformat() if record.last_day else None,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        "updated_by": record.updated_by,
        "ended_at": record.ended_at.isoformat() if record.ended_at else None,
        "ended_by": record.ended_by,
    }
    values |= {name: value for name, value in optional.items() if value is not None}
    return {name: _serializer.serialize(value) for name, value in values.items()}


def record_of(item: Mapping[str, Any]) -> ExceptionRecord:
    values = {name: _deserializer.deserialize(value) for name, value in item.items()}
    type_ = RecordType(values["type"])
    return ExceptionRecord(
        id=values["id"],
        key=values["SK"],
        repository_id=int(values["repository_id"]),
        type=type_,
        scope=match_of(type_.result, values["scope"]),
        reason=values["reason"],
        created_at=datetime.fromisoformat(values["created_at"]),
        created_by=values["created_by"],
        version=int(values["version"]),
        last_day=_day(values.get("last_day")),
        updated_at=_when(values.get("updated_at")),
        updated_by=values.get("updated_by"),
        ended_at=_when(values.get("ended_at")),
        ended_by=values.get("ended_by"),
        changes=tuple(
            Revision(datetime.fromisoformat(each["at"]), Action(each["action"]), _day(each["last_day"]))
            for each in values["changes"]
        ),
    )


def create_write_client() -> Any:
    """An automatic repeat of a conditional write would fail its own condition: one attempt."""
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return boto3.client("dynamodb", config=config)


def one_attempt(write: Callable[[], object]) -> None:
    """Tell a refused write from one whose outcome is not known."""
    try:
        write()
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            raise ConditionFailedError from None
        # A client error was refused before it applied; after one of the service, nobody can tell.
        if 400 <= error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) < 500:
            raise RejectedError from error
        raise StoreUnavailableError from error
    except BotoCoreError as error:
        raise StoreUnavailableError from error


class ExceptionsTable:
    def __init__(self, client: Any, table: str) -> None:
        self._client = client
        self._table = table

    def all(self) -> list[ExceptionRecord]:
        return self._query("PK = :pk", {":pk": {"S": PARTITION}})

    def of_repository(self, repository_id: int) -> list[ExceptionRecord]:
        """Only this code separates repositories: the prefix ends with `#`, and each item is checked again."""
        values = {":pk": {"S": PARTITION}, ":prefix": {"S": f"{repository_id}#"}}
        found = self._query("PK = :pk AND begins_with(SK, :prefix)", values)
        return [record for record in found if record.repository_id == repository_id]

    def _query(self, condition: str, values: Mapping[str, Any]) -> list[ExceptionRecord]:
        try:
            pages = self._client.get_paginator("query").paginate(
                TableName=self._table,
                KeyConditionExpression=condition,
                ExpressionAttributeValues=values,
                ConsistentRead=True,
            )
            return [record_of(item) for page in pages for item in page["Items"]]
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error


class ExceptionsWriter(ExceptionsTable):
    def __init__(self, client: Any, table: str, write_client: Any) -> None:
        super().__init__(client, table)
        self._writer = write_client

    def find(self, key: str) -> ExceptionRecord | None:
        found = self._query("PK = :pk AND SK = :sk", {":pk": {"S": PARTITION}, ":sk": {"S": key}})
        return found[0] if found else None

    def create(self, record: ExceptionRecord) -> None:
        self._put(record, ConditionExpression="attribute_not_exists(PK)")

    def replace(self, record: ExceptionRecord, shown_version: int, today: str) -> None:
        self._put(
            record,
            ConditionExpression="#version = :shown AND attribute_not_exists(ended_at) AND "
            "(attribute_not_exists(last_day) OR last_day >= :today)",
            ExpressionAttributeNames={"#version": "version"},
            ExpressionAttributeValues={":shown": {"N": str(shown_version)}, ":today": {"S": today}},
        )

    def _put(self, record: ExceptionRecord, **condition: Any) -> None:
        one_attempt(lambda: self._writer.put_item(TableName=self._table, Item=item_of(record), **condition))
