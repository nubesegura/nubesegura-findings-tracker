"""The report bucket of the Security Hub portal: only two kinds of object are read, and never listed or written.

The key of a detail is built from an entry of the list that was already validated. A file that cannot be read for lack
of access or because it is not there is a failed reading; any other fault of the service can work later.
"""

from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.receive import StoreUnavailableError
from findings_tracker.domain.sechub_report import (
    MAX_DETAIL_BYTES,
    MAX_LIST_BYTES,
    ListedReport,
    Reason,
    SechubError,
)

CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 10
MAX_ATTEMPTS = 3
LIST_KEY = "totals/latest.json"
_CHUNK_BYTES = 1024 * 1024
_ABSENT_OR_DENIED_STATUS = (403, 404)
# The key of the other project answers with a bad request when it cannot be used.
_UNUSABLE_CODES = frozenset(
    {"InvalidObjectState", "KMS.DisabledException", "KMS.NotFoundException", "KMS.KMSInvalidStateException"}
)


def create_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )
    return boto3.client("s3", config=config)


class S3SechubReports:
    def __init__(self, client: Any, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    def listing(self) -> bytes:
        return self._read(LIST_KEY, MAX_LIST_BYTES)

    def detail(self, listed: ListedReport) -> bytes:
        return self._read(f"detail/{listed.day.isoformat()}/{listed.run_id}.json", MAX_DETAIL_BYTES)

    def _read(self, key: str, max_bytes: int) -> bytes:
        try:
            answer = self._client.get_object(Bucket=self._bucket, Key=key)
            body = answer["Body"]
            try:
                if answer["ContentLength"] > max_bytes:
                    raise SechubError(Reason.TOO_LARGE)
                data = bytearray()
                # The declared size is not trusted alone: never more than one byte over the limit is read.
                while chunk := body.read(min(_CHUNK_BYTES, max_bytes + 1 - len(data))):
                    data += chunk
                    if len(data) > max_bytes:
                        raise SechubError(Reason.TOO_LARGE)
            finally:
                body.close()
        except ClientError as error:
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            code = error.response.get("Error", {}).get("Code")
            if status in _ABSENT_OR_DENIED_STATUS or code in _UNUSABLE_CODES:
                raise SechubError(Reason.UNREADABLE) from None
            raise StoreUnavailableError from error
        except BotoCoreError as error:
            raise StoreUnavailableError from error
        return bytes(data)
