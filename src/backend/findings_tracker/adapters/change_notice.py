"""The email that something changed in the exceptions (design 7): a direct publish for each operation, without type,
name, repository or person."""

from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

SUBJECT = "Findings tracker: exceptions changed"
MESSAGE = "A change was made in the exceptions of the findings tracker. Open the portal. Reference: {request}"
CONNECT_TIMEOUT_SECONDS = 1
READ_TIMEOUT_SECONDS = 1
ATTEMPTS = 2


def create_client() -> Any:
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return boto3.client("sns", config=config)


class TopicNotice:
    def __init__(self, client: Any, topic: str) -> None:
        self._client = client
        self._topic = topic

    def send(self, request: str) -> bool:
        for _ in range(ATTEMPTS):
            try:
                self._client.publish(TopicArn=self._topic, Subject=SUBJECT, Message=MESSAGE.format(request=request))
                return True
            except ClientError, BotoCoreError:
                continue
        return False
