"""The `STATE` items of the history table, the only thing the `state` function may read (design 4.5 and 8)."""

from collections.abc import Mapping
from typing import Any

import boto3
from botocore.config import Config

from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.application.process import Stream, StreamRecord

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


class StateReader:
    """One consistent query of the partition `STATE`; it offers nothing else of the table."""

    def __init__(self, client: Any, table: str) -> None:
        self._history = DynamoHistory(client, table)

    def records(self) -> Mapping[Stream, StreamRecord]:
        return self._history.records()
