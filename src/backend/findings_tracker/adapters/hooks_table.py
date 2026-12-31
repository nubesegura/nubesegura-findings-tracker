"""The table of the exceptions of the hooks (design-hooks 5.3): it is in another account and is named by its complete
ARN. The reader scans it; the writer reads one item and makes one conditional attempt."""

from collections.abc import Mapping
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.adapters.exceptions_table import one_attempt
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.hook_exceptions import (
    CONDITION_ATTRIBUTES,
    Foreign,
    HookRecord,
    Value,
    delete_after,
)

_PARTITION, _SORT = "account_id", "exception_key"
_TTL = "expires_ttl"


def _typed(value: Value) -> Mapping[str, Any]:
    return value.raw if isinstance(value, Foreign) else {"S": value}


def _key(account_id: str, exception_key: str) -> dict[str, Any]:
    return {_PARTITION: {"S": account_id}, _SORT: {"S": exception_key}}


def stored_item(record: HookRecord) -> dict[str, Any]:
    """The item with the types of the table: what was read, attribute by attribute."""
    attributes = {name: _typed(value) for name, value in record.attributes.items()}
    return _key(record.account_id, record.exception_key) | attributes


def item_of(record: HookRecord) -> dict[str, Any]:
    """The item of a new record; only a record with a readable last day is written."""
    assert record.last_day  # noqa: S101 - a new record has one
    return stored_item(record) | {_TTL: {"N": str(delete_after(record.last_day))}}


def record_of(item: Mapping[str, Any]) -> HookRecord:
    attributes = {
        name: value["S"] if "S" in value else Foreign(value)
        for name, value in item.items()
        if name not in (_PARTITION, _SORT)
    }
    return HookRecord(item[_PARTITION]["S"], item[_SORT]["S"], attributes)


def condition_of(shown: HookRecord | None, not_before: str | None = None) -> dict[str, Any]:
    """The write applies only if the record is still the one that was shown (`_condition` of the loader); with
    `not_before`, also only if it has not expired."""
    if shown is None:
        return {"ConditionExpression": "attribute_not_exists(account_id)"}
    parts, names, values = ["attribute_exists(account_id)"], {}, {}
    for index, attribute in enumerate(CONDITION_ATTRIBUTES):
        names[f"#{index}"] = attribute
        if attribute in shown.attributes:
            parts.append(f"#{index} = :{index}")
            values[f":{index}"] = _typed(shown.attributes[attribute])
        else:
            parts.append(f"attribute_not_exists(#{index})")
    if not_before:
        parts.append(f"#{CONDITION_ATTRIBUTES.index('expires_on')} >= :today")
        values[":today"] = {"S": not_before}
    condition: dict[str, Any] = {"ConditionExpression": " AND ".join(parts), "ExpressionAttributeNames": names}
    if values:
        condition["ExpressionAttributeValues"] = values
    return condition


class HooksTable:
    def __init__(self, client: Any, table: str) -> None:
        self._client = client
        self._table = table

    def all(self) -> list[HookRecord]:
        try:
            pages = self._client.get_paginator("scan").paginate(TableName=self._table, ConsistentRead=True)
            return [record_of(item) for page in pages for item in page["Items"]]
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error


class HooksWriter(HooksTable):
    def __init__(self, client: Any, table: str, write_client: Any) -> None:
        super().__init__(client, table)
        self._writer = write_client

    def find(self, account_id: str, exception_key: str) -> HookRecord | None:
        try:
            response = self._client.get_item(
                TableName=self._table, Key=_key(account_id, exception_key), ConsistentRead=True
            )
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        item = response.get("Item")
        return None if item is None else record_of(item)

    def put(self, record: HookRecord, shown: HookRecord | None, not_before: str | None) -> None:
        condition = condition_of(shown, not_before)
        one_attempt(lambda: self._writer.put_item(TableName=self._table, Item=item_of(record), **condition))

    def delete(self, shown: HookRecord) -> None:
        key, condition = _key(shown.account_id, shown.exception_key), condition_of(shown)
        one_attempt(lambda: self._writer.delete_item(TableName=self._table, Key=key, **condition))
