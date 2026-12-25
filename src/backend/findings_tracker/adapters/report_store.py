"""The reports bucket: an object is written only if its key is new, and read as it was written."""

from collections.abc import Iterator, Mapping
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.process import StoredReport
from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.report import MAX_OPEN_BYTES

CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 4
# A repeated write is harmless: the condition answers that the object exists.
MAX_ATTEMPTS = 2
_EXISTS = "PreconditionFailed"


def create_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )
    return boto3.client("s3", config=config)


class S3ReportStore:
    def __init__(self, client: Any, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    def create(self, key: str, body: bytes, metadata: Mapping[str, str]) -> bool:
        try:
            self._client.put_object(Bucket=self._bucket, Key=key, Body=body, Metadata=dict(metadata), IfNoneMatch="*")
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == _EXISTS:
                return False
            raise StoreUnavailableError from error
        except BotoCoreError as error:
            raise StoreUnavailableError from error
        return True

    def stored_keys(self) -> Iterator[str]:
        """Every stored report. Only for an operator: the functions have no `ListBucket`."""
        try:
            for page in self._client.get_paginator("list_objects_v2").paginate(Bucket=self._bucket, Prefix="reports/"):
                yield from (each["Key"] for each in page.get("Contents", ()))
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error

    def read(self, key: str) -> StoredReport:
        """A missing object is also `StoreUnavailableError`: without `ListBucket`, S3 answers that access is denied."""
        try:
            answer = self._client.get_object(Bucket=self._bucket, Key=key)
            # One byte more than any report that was accepted: a bigger object is refused when it is opened.
            body = answer["Body"].read(MAX_OPEN_BYTES + 1)
        except (ClientError, BotoCoreError) as error:
            raise StoreUnavailableError from error
        return StoredReport(body, answer["Metadata"])
