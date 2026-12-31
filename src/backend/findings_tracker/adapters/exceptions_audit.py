"""The audit of the exceptions in the reports bucket (design 2.2): `audit/<id>/...-intent.json` and `-result.json`."""

import base64
import json
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.adapters.hooks_table import stored_item
from findings_tracker.application.manage_exceptions import Operation
from findings_tracker.application.read_exceptions import AuditedOperation
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.coverage import values_of
from findings_tracker.domain.exception_record import ExceptionRecord
from findings_tracker.domain.hook_exceptions import HookRecord
from findings_tracker.domain.registration import creator_of

PREFIX = "audit/"
CONNECT_TIMEOUT_SECONDS = 1
READ_TIMEOUT_SECONDS = 2
# Each object has its own key: a repeated write that finds it there was already written.
ATTEMPTS = 2
_EXISTS = "PreconditionFailed"


def create_write_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return boto3.client("s3", config=config)


def _document(record: ExceptionRecord | HookRecord | None) -> dict[str, object] | None:
    if record is None:
        return None
    if isinstance(record, HookRecord):
        texts: dict[str, object] = {name: record.text(name) for name in ("reason", "created_at", "created_by")}
        return texts | {
            "type": record.type.value,
            "scope": {"account_id": record.account_id, "exception_key": record.exception_key},
            "last_day": record.last_day.isoformat() if record.last_day else None,
        }
    return {
        "repository_id": record.repository_id,
        "type": record.type.value,
        "scope": values_of(record.scope),
        "last_day": record.last_day.isoformat() if record.last_day else None,
        "reason": record.reason,
        "created_at": record.created_at.isoformat(),
        "created_by": record.created_by,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        "updated_by": record.updated_by,
        "ended_at": record.ended_at.isoformat() if record.ended_at else None,
        "ended_by": record.ended_by,
        "version": record.version,
    }


def _binary(value: object) -> str:
    """Binary values of an item, written as the command line of DynamoDB takes them."""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    raise TypeError


def _before(record: ExceptionRecord | HookRecord | None) -> dict[str, object] | None:
    """The item of a hook is kept whole: after its deletion there is no other copy to write it again from."""
    document = _document(record)
    if document is not None and isinstance(record, HookRecord):
        document["item"] = stored_item(record)
    return document


class ExceptionsAudit:
    def __init__(self, client: Any, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    def operations(self, record_id: str) -> list[AuditedOperation]:
        """Oldest first; the two objects of one operation share its `audit_id`."""
        found: dict[str, dict[str, Any]] = {}
        try:
            pages = self._client.get_paginator("list_objects_v2").paginate(
                Bucket=self._bucket, Prefix=f"{PREFIX}{record_id}/"
            )
            for page in pages:
                for listed in page.get("Contents", ()):
                    answer = self._client.get_object(Bucket=self._bucket, Key=listed["Key"])
                    record = json.loads(answer["Body"].read())
                    found.setdefault(record["audit_id"], {}).update(record)
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        operations = [
            AuditedOperation(
                action=each["action"],
                at=each["at"],
                by=each["by"],
                result=each.get("result"),
                before=each.get("before"),
                after=each.get("after"),
                request=each.get("request"),
            )
            for each in found.values()
        ]
        return sorted(operations, key=lambda each: each.at)

    def intent(self, operation: Operation) -> None:
        self._write(operation, "intent", {})

    def result(self, operation: Operation, result: str) -> None:
        self._write(operation, "result", {"result": result})

    def _write(self, operation: Operation, kind: str, more: dict[str, str]) -> None:
        record_id = operation.record.id
        content = {
            "version": 1,
            "audit_id": operation.audit_id,
            "action": operation.action.value,
            "type": operation.record.type.value,
            "id": record_id,
            "at": operation.at.isoformat(),
            "by": creator_of(operation.actor.user_name),
            "sub": operation.actor.subject,
            "before": _before(operation.before),
            "after": _document(operation.after),
            "request": operation.actor.request,
        } | more
        key = f"{PREFIX}{record_id}/{operation.at:%Y-%m-%dT%H%M%S%fZ}-{operation.audit_id}-{kind}.json"
        body = json.dumps(content, default=_binary).encode()
        for attempt in range(1, ATTEMPTS + 1):
            try:
                self._client.put_object(Bucket=self._bucket, Key=key, Body=body, IfNoneMatch="*")
                return
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") == _EXISTS:
                    return
                if attempt == ATTEMPTS:
                    raise StoreUnavailableError from error
            except BotoCoreError as error:
                if attempt == ATTEMPTS:
                    raise StoreUnavailableError from error
