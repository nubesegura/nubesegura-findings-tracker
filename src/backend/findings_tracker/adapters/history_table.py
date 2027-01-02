"""The history table (design 4.5). Items are written with `PutItem` inside transactions, never deleted, and an event
is written only if it does not exist. The one item written again is the answer about the severity of a vulnerability.

Every write of a stream names the version that was read, so of two executions only one gets through.
"""

import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, replace
from datetime import datetime
from typing import Any

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.migrate import Move, StoredFinding
from findings_tracker.application.process import (
    ConflictError,
    ItemTooLargeError,
    Pending,
    Snapshot,
    Stream,
    StreamRecord,
    Update,
)
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.application.severity import Answer
from findings_tracker.domain import identity as identities
from findings_tracker.domain.history import (
    Cause,
    Change,
    Event,
    EventType,
    Finding,
    Image,
    Outcome,
    ScanRecord,
    Status,
    StreamState,
)
from findings_tracker.domain.identity import (
    Attributes,
    CheckovIdentity,
    EcrIdentity,
    FindingKey,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
)
from findings_tracker.domain.report import FailureReason, ScanOrder, Severity, Tool
from findings_tracker.domain.severity import rank

CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 5
# A transaction carries its own token, so the retries of the client do not apply it twice.
MAX_ATTEMPTS = 3
# DynamoDB admits 100 actions and 4 MB in a transaction: the rest is for the state and the scan.
MAX_CHANGE_ACTIONS = 90
MAX_CHANGE_BYTES = 3_500_000
# DynamoDB admits 400 KB in an item, names included.
MAX_ITEM_BYTES = 380_000
_NO_SEVERITY = "none"
_CONFLICTS = frozenset({"ConditionalCheckFailed", "TransactionConflict"})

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


def _order(text: str) -> ScanOrder:
    epoch, run_number, run_attempt = text.split("-")
    return ScanOrder(int(epoch), int(run_number), int(run_attempt))


def _partition(stream: Stream) -> str:
    return f"S#{stream.repository_key}#{stream.tool}"


def _state_key(stream: Stream) -> Item:
    return _wire({"PK": "STATE", "SK": f"{stream.repository_key}#{stream.tool}"})


def _answer_key(identifier: str) -> Item:
    return _wire({"PK": f"V#{identifier}", "SK": "META"})


def _identity(identity: Identity) -> dict[str, Any]:
    values = asdict(identity)
    return {name: sorted(value) if isinstance(value, frozenset) else value for name, value in values.items()}


def _read_identity(tool: str, values: dict[str, Any]) -> Identity:
    match tool:
        case "checkov":
            return CheckovIdentity(values["rule"], values["file"], values["resource"], int(values["number"]))
        case "pip-audit":
            return PipAuditIdentity(values["file"], values["package"], frozenset(values["identifiers"]))
        case "gitleaks":
            numbers = {"number": int(values["number"]), "origin_line": int(values["origin_line"])}
            fields: dict[str, Any] = values | numbers | {"commits": frozenset(values["commits"])}
            return GitleaksIdentity(**fields)
        case "ecr":
            return EcrIdentity(values["image"], values["package"], values["vulnerability"])
        case _:
            raise ValueError(tool)


def _image(image: Image) -> dict[str, Any]:
    return asdict(image) | {"scanned_at": _time(image.scanned_at)}


def _read_image(values: Mapping[str, str]) -> Image:
    return Image(values["name"], values["commit"], values["digest"], datetime.fromisoformat(values["scanned_at"]))


def _document(finding: Finding) -> dict[str, Any]:
    attributes = asdict(finding.attributes)
    # Only a solved finding of an image has it: the items of the other tools keep their shape.
    image = {"solved_image": _image(finding.solved_image)} if finding.solved_image else {}
    return image | {
        "finding_id": finding.finding_id,
        "key_version": finding.key.version,
        "key_digest": finding.key.digest,
        "identity": _identity(finding.identity),
        "status": finding.status.value,
        "severity": finding.severity and finding.severity.value,
        "attributes": attributes | {n: list(attributes[n]) for n in ("versions", "fix_versions")},
        "opened_at": _time(finding.opened_at),
        "opened_commit": finding.opened_commit,
        "open_since": _time(finding.open_since),
        "solved_at": _time(finding.solved_at),
        "solved_commit": finding.solved_commit,
        "last_seen": _time(finding.last_seen),
    }


def read_finding(tool: str, values: dict[str, Any]) -> Finding:
    attributes = values["attributes"]
    line = attributes["line"]
    return Finding(
        finding_id=values["finding_id"],
        key=FindingKey(int(values["key_version"]), values["key_digest"]),
        identity=_read_identity(tool, values["identity"]),
        status=Status(values["status"]),
        severity=Severity(values["severity"]) if values["severity"] else None,
        attributes=Attributes(
            line=None if line is None else int(line),
            rule_name=attributes["rule_name"],
            check_status=attributes["check_status"],
            versions=tuple(attributes["versions"]),
            fix_versions=tuple(attributes["fix_versions"]),
        ),
        opened_at=datetime.fromisoformat(values["opened_at"]),
        opened_commit=values["opened_commit"],
        open_since=datetime.fromisoformat(values["open_since"]),
        solved_at=_when(values["solved_at"]),
        solved_commit=values["solved_commit"],
        last_seen=_when(values["last_seen"]),
        solved_image=_read_image(values["solved_image"]) if "solved_image" in values else None,
    )


def _finding_item(stream: Stream, change: Change, order: ScanOrder, keep_before: bool) -> Item:
    finding = change.finding
    values = _document(finding) | {
        "PK": _partition(stream),
        "SK": str(finding.key),
        "G1PK": "ACTIVE" if finding.is_open else "SOLVED",
        "G1SK": f"{rank(finding.severity)}#{finding.open_since.isoformat()}#{finding.finding_id}",
        "written_by": str(order),
    }
    if keep_before and change.previous:
        values["before"] = _document(change.previous)
    return _wire(values)


def _event_item(stream: Stream, finding: Finding, event: Event) -> Item:
    cause = {"cause": event.cause.value} if event.cause else {}
    return _wire(
        cause
        | {
            "PK": f"F#{event.finding_id}",
            "SK": f"E#{event.order}#{event.type}",
            "finding_pk": _partition(stream),
            "finding_sk": str(finding.key),
            "at": _time(event.at),
            "commit": event.commit,
            "tool_version": event.tool_version,
        }
    )


def read_event(finding_id: str, values: dict[str, Any]) -> Event:
    _, order, type_ = values["SK"].split("#")
    at = datetime.fromisoformat(values["at"])
    cause = Cause(values["cause"]) if "cause" in values else None
    return Event(finding_id, EventType(type_), _order(order), at, values["commit"], values["tool_version"], cause)


def _scan_values(scan: ScanRecord) -> dict[str, Any]:
    return {
        "order": str(scan.order),
        "at": _time(scan.at),
        "commit": scan.commit,
        "tool_version": scan.tool_version,
        "outcome": scan.outcome.value,
        "reason": scan.reason and scan.reason.value,
        "findings_count": scan.findings_count,
    }


def _scan_item(stream: Stream, scan: ScanRecord) -> Item:
    return _wire(
        _scan_values(scan)
        | {
            "PK": _partition(stream),
            "SK": f"R#{scan.order}",
            "G1PK": "SCAN",
            "G1SK": f"{scan.at.isoformat()}#{stream.repository_key}#{stream.tool}",
        }
    )


def read_scan_record(values: dict[str, Any]) -> ScanRecord:
    # Records stored before the count was kept do not have it.
    count = values.get("findings_count")
    return ScanRecord(
        _order(values["order"]),
        datetime.fromisoformat(values["at"]),
        values["commit"],
        values["tool_version"],
        Outcome(values["outcome"]),
        FailureReason(values["reason"]) if values["reason"] else None,
        None if count is None else int(count),
    )


def _read_record(values: dict[str, Any]) -> StreamRecord:
    last_order, pending, last_scan = values["last_order"], values["pending"], values["last_scan"]
    return StreamRecord(
        version=int(values["version"]),
        state=StreamState(
            _order(last_order) if last_order else None,
            _when(values["last_success_at"]),
            tuple(map(_read_image, values.get("images", ()))),
        ),
        pending=Pending(
            _order(pending["order"]),
            datetime.fromisoformat(pending["at"]),
            pending["commit"],
            pending["allow_empty"],
        )
        if pending
        else None,
        last_scan=read_scan_record(last_scan) if last_scan else None,
        open_by_severity={
            None if name == _NO_SEVERITY else Severity(name): int(count)
            for name, count in values["open_by_severity"].items()
        },
        identity_version=int(values["identity_version"]),
        # Items stored before the rules were kept do not have them.
        rules_run=tuple(values.get("rules_run", ())),
    )


def _state_item(stream: Stream, record: StreamRecord) -> Item:
    pending, last_scan, state = record.pending, record.last_scan, record.state
    images = {"images": [_image(image) for image in state.images]} if state.images else {}
    return _state_key(stream) | _wire(
        images
        | {
            "version": record.version,
            "identity_version": record.identity_version,
            "rules_run": list(record.rules_run),
            "last_order": str(state.last_order) if state.last_order else None,
            "last_success_at": _time(state.last_success_at),
            "pending": asdict(pending) | {"order": str(pending.order), "at": _time(pending.at)} if pending else None,
            "last_scan": _scan_values(last_scan) if last_scan else None,
            "open_by_severity": {
                severity.value if severity else _NO_SEVERITY: count
                for severity, count in record.open_by_severity.items()
            },
        }
    )


def _size(item: Item) -> int:
    """The length of the request form of an item, which is never smaller than what DynamoDB counts."""
    return len(json.dumps(item))


def _chunks(groups: Sequence[Sequence[Item]]) -> Iterator[list[Item]]:
    """Groups of items that share a transaction: a finding never goes apart from its event."""
    chunk: list[Item] = []
    size = 0
    for group in groups:
        group_size = sum(map(_size, group))
        if chunk and (len(chunk) + len(group) > MAX_CHANGE_ACTIONS or size + group_size > MAX_CHANGE_BYTES):
            yield chunk
            chunk, size = [], 0
        chunk.extend(group)
        size += group_size
    yield chunk


class DynamoHistory:
    def __init__(self, client: Any, table: str) -> None:
        self._client = client
        self._table = table

    def read(self, stream: Stream) -> Snapshot:
        try:
            state = self._client.get_item(TableName=self._table, Key=_state_key(stream), ConsistentRead=True)
            findings = tuple(self._findings(stream))
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        record = _read_record(_plain(state["Item"])) if "Item" in state else StreamRecord()
        return Snapshot(record, findings)

    def records(self) -> Mapping[Stream, StreamRecord]:
        try:
            pages = self._client.get_paginator("query").paginate(
                TableName=self._table,
                KeyConditionExpression="PK = :pk",
                ExpressionAttributeValues=_wire({":pk": "STATE"}),
                ConsistentRead=True,
            )
            items = [_plain(item) for page in pages for item in page["Items"]]
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        records = {}
        for values in items:
            repository_key, tool = values["SK"].split("#")
            records[Stream(repository_key, Tool(tool))] = _read_record(values)
        return records

    def indexed(self, partition: str, before: str | None = None) -> Iterator[dict[str, Any]]:
        """One partition of `gsi1` in its order, or backwards from before the position `before`."""
        condition, values = "G1PK = :pk", {":pk": partition}
        if before is not None:
            condition, values = f"{condition} AND G1SK < :before", values | {":before": before}
        try:
            pages = self._client.get_paginator("query").paginate(
                TableName=self._table,
                IndexName="gsi1",
                KeyConditionExpression=condition,
                ExpressionAttributeValues=_wire(values),
                ScanIndexForward=partition != "SCAN",
            )
            for page in pages:
                yield from map(_plain, page["Items"])
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error

    def item(self, partition: str, sort: str) -> dict[str, Any] | None:
        try:
            key = _wire({"PK": partition, "SK": sort})
            found = self._client.get_item(TableName=self._table, Key=key, ConsistentRead=True)
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        return _plain(found["Item"]) if "Item" in found else None

    def finding_items(self, partition: str) -> Iterator[dict[str, Any]]:
        """Every finding of a stream, the replaced ones included."""
        return self._items(partition, "K#")

    def event_items(self, finding_id: str) -> Iterator[dict[str, Any]]:
        return self._items(f"F#{finding_id}", "E#")

    def _findings(self, stream: Stream) -> Iterator[StoredFinding]:
        pages = self._client.get_paginator("query").paginate(
            TableName=self._table,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :prefix)",
            ExpressionAttributeValues=_wire({":pk": _partition(stream), ":prefix": "K#"}),
            ConsistentRead=True,
        )
        for page in pages:
            for item in page["Items"]:
                values = _plain(item)
                if "replaced_by" in values:
                    continue
                before = values.get("before")
                yield StoredFinding(
                    read_finding(stream.tool, values),
                    _order(values["written_by"]),
                    read_finding(stream.tool, before) if before else None,
                )

    def write(self, stream: Stream, read: StreamRecord, update: Update) -> None:
        """One transaction when everything fits. If not, the first marks the stream as pending, keeping in each item
        what it was before, and the last one removes the mark and moves the order."""
        order = update.pending.order
        groups = [self._group(stream, change, order) for change in update.changes]
        if any(_size(item) > MAX_ITEM_BYTES for group in groups for item in group):
            raise ItemTooLargeError
        chunks = list(_chunks(groups))
        if len(chunks) == 1 and not read.pending:
            # Nobody can see this scan half written, so no item needs what it was before.
            for group in groups:
                group[0].pop("before", None)
        version = read.version
        for number, chunk in enumerate(chunks, start=1):
            actions = [self._action(item) for item in chunk]
            if number == len(chunks):
                closed = StreamRecord(
                    version + 1,
                    update.state,
                    None,
                    update.scan,
                    update.open_by_severity,
                    read.identity_version,
                    update.rules_run,
                )
                actions.append(self._move(stream, version, closed))
                actions.append(self._new(_scan_item(stream, update.scan)))
            elif number == 1 and not read.pending:
                marked = replace(read, version=version + 1, pending=update.pending)
                actions.append(self._move(stream, version, marked))
                version += 1
            else:
                actions.append(self._unmoved(stream, version))
            self._transact(actions)

    def record_late(self, stream: Stream, scan: ScanRecord) -> bool:
        return self._put_new(_scan_item(stream, scan))

    def scans(self, stream: Stream) -> Sequence[ScanRecord]:
        return [read_scan_record(values) for values in self._items(_partition(stream), "R#")]

    def events(self, finding_id: str) -> Sequence[Event]:
        """The history of one finding, in order."""
        return [read_event(finding_id, values) for values in self.event_items(finding_id)]

    def _items(self, partition: str, prefix: str) -> Iterator[dict[str, Any]]:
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

    def seed(
        self,
        stream: Stream,
        findings: Sequence[StoredFinding],
        events: Sequence[tuple[Finding, Event]],
        scans: Sequence[ScanRecord],
        record: StreamRecord,
    ) -> None:
        """What a rebuild starts from, into its new table. Only what is not there is written, so that a seed that was
        cut goes on and nothing that is there changes. The state goes last: without it, the seed runs again."""
        items = [_finding_item(stream, Change(each.finding, None, None), each.written_by, False) for each in findings]
        items += [_event_item(stream, finding, event) for finding, event in events]
        items += [_scan_item(stream, scan) for scan in scans]
        items.append(_state_item(stream, record))
        for item in items:
            self._put_new(item)

    def _put_new(self, item: Item) -> bool:
        """`False` when the item is there already."""
        try:
            self._client.put_item(**self._new(item)["Put"])
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise StoreUnavailableError from error
        except BotoCoreError as error:
            raise StoreUnavailableError from error
        return True

    def migrate(self, stream: Stream, read: StreamRecord, moves: Sequence[Move], pending: Pending) -> None:
        """A new item and the mark on the old one share a transaction, and each transaction moves the stream."""
        chunks = list(_chunks([self._moved(stream, move) for move in moves]))
        version = read.version
        for number, chunk in enumerate(chunks, start=1):
            current = identities.IDENTITY_VERSION if number == len(chunks) else read.identity_version
            record = replace(read, version=version + 1, pending=pending, identity_version=current)
            actions = [self._moving(item) for item in chunk]
            self._transact([*actions, self._move(stream, version, record)])
            version += 1

    def _moved(self, stream: Stream, move: Move) -> list[Item]:
        old = _finding_item(stream, Change(move.old.finding, None, None), move.old.written_by, False)
        # Without its index keys it is not listed; its events still find it, and it says where it went.
        del old["G1PK"], old["G1SK"]
        old["replaced_by"] = {"S": str(move.into)}
        if not move.new:
            return [old]
        new = Change(move.new.finding, move.new.before, None)
        return [_finding_item(stream, new, move.new.written_by, True), old]

    def _moving(self, item: Item) -> dict[str, Any]:
        unused = "replaced_by" if "replaced_by" in item else "PK"
        return {
            "Put": {
                "TableName": self._table,
                "Item": item,
                "ConditionExpression": f"attribute_not_exists({unused})",
            }
        }

    def answer(self, identifier: str) -> Answer | None:
        try:
            found = self._client.get_item(TableName=self._table, Key=_answer_key(identifier), ConsistentRead=True)
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        if "Item" not in found:
            return None
        values = _plain(found["Item"])
        severity = Severity(values["severity"]) if values["severity"] else None
        return Answer(severity, datetime.fromisoformat(values["asked_at"]))

    def keep(self, identifier: str, answer: Answer) -> None:
        values = {"severity": answer.severity and answer.severity.value, "asked_at": _time(answer.asked_at)}
        try:
            self._client.put_item(TableName=self._table, Item=_answer_key(identifier) | _wire(values))
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error

    def open_without_severity(self) -> Iterator[frozenset[str]]:
        """From `gsi1`: the open findings of the rank of "No severity"; only vulnerabilities have identifiers."""
        try:
            pages = self._client.get_paginator("query").paginate(
                TableName=self._table,
                IndexName="gsi1",
                KeyConditionExpression="G1PK = :pk AND begins_with(G1SK, :rank)",
                ExpressionAttributeValues=_wire({":pk": "ACTIVE", ":rank": f"{rank(None)}#"}),
            )
            for page in pages:
                for item in page["Items"]:
                    identity = _plain(item)["identity"]
                    if "identifiers" in identity:
                        yield frozenset(identity["identifiers"])
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error

    def _group(self, stream: Stream, change: Change, order: ScanOrder) -> list[Item]:
        group = [_finding_item(stream, change, order, keep_before=True)]
        if change.event:
            group.append(_event_item(stream, change.finding, change.event))
        return group

    def _action(self, item: Item) -> dict[str, Any]:
        """An event is written only if it is new, and a finding only once by each scan."""
        if "written_by" not in item:
            return self._new(item)
        condition = "attribute_not_exists(written_by) OR written_by <> :order"
        return {
            "Put": {
                "TableName": self._table,
                "Item": item,
                "ConditionExpression": condition,
                "ExpressionAttributeValues": {":order": item["written_by"]},
            }
        }

    def _new(self, item: Item) -> dict[str, Any]:
        return {"Put": {"TableName": self._table, "Item": item, "ConditionExpression": "attribute_not_exists(PK)"}}

    def _move(self, stream: Stream, version: int, record: StreamRecord) -> dict[str, Any]:
        put: dict[str, Any] = {"TableName": self._table, "Item": _state_item(stream, record)}
        if version:
            put["ConditionExpression"] = "#version = :version"
            put["ExpressionAttributeNames"] = {"#version": "version"}
            put["ExpressionAttributeValues"] = _wire({":version": version})
        else:
            put["ConditionExpression"] = "attribute_not_exists(PK)"
        return {"Put": put}

    def _unmoved(self, stream: Stream, version: int) -> dict[str, Any]:
        return {
            "ConditionCheck": {
                "TableName": self._table,
                "Key": _state_key(stream),
                "ConditionExpression": "#version = :version",
                "ExpressionAttributeNames": {"#version": "version"},
                "ExpressionAttributeValues": _wire({":version": version}),
            }
        }

    def _transact(self, actions: list[dict[str, Any]]) -> None:
        try:
            self._client.transact_write_items(TransactItems=actions)
        except ClientError as error:
            reasons = {reason.get("Code") for reason in error.response.get("CancellationReasons", [])} - {"None"}
            if reasons and reasons <= _CONFLICTS:
                raise ConflictError from None
            raise StoreUnavailableError from error
        except BotoCoreError as error:
            raise StoreUnavailableError from error
