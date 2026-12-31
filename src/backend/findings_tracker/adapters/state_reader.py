"""The `STATE` items of the history table and its index of active findings, the only things that the `state` function
may read (design 4.5 and 8; exceptions design 4)."""

from collections.abc import Iterator, Mapping
from typing import Any

import boto3
from botocore.config import Config

from findings_tracker.adapters.history_table import DynamoHistory, read_finding
from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import Listed
from findings_tracker.domain.report import Tool

# A person waits for this answer: shorter than the limits of the processing.
CONNECT_TIMEOUT_SECONDS = 1
READ_TIMEOUT_SECONDS = 2
MAX_ATTEMPTS = 2


def create_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )
    return boto3.client("dynamodb", config=config)


def stream_of(partition: str) -> Stream:
    _, repository_key, tool = partition.split("#")
    return Stream(repository_key, Tool(tool))


def listed(history: DynamoHistory, *, solved: bool) -> Iterator[Listed]:
    """The findings of one partition of the index, in the order of the list."""
    for values in history.indexed("SOLVED" if solved else "ACTIVE"):
        stream = stream_of(values["PK"])
        yield Listed(values["G1SK"], stream, read_finding(stream.tool, values))


class StateReader:
    """The partition `STATE` and the active findings; it offers nothing else of the table."""

    def __init__(self, client: Any, table: str) -> None:
        self._history = DynamoHistory(client, table)

    def records(self) -> Mapping[Stream, StreamRecord]:
        return self._history.records()

    def active(self) -> Iterator[Listed]:
        return listed(self._history, solved=False)
