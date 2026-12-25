"""The distribution of the site, and the message to the owner that it was disabled."""

from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from findings_tracker.application.cut_site import CutFailedError

CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 10
MAX_ATTEMPTS = 3
SUBJECT = "findings tracker: site disabled"
MESSAGE = "The automatic cut disabled the website of the findings tracker. The runbook says how to enable it again."


def _config() -> Config:
    return Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )


def create_distribution_client() -> Any:
    return boto3.client("cloudfront", config=_config())


def create_notice_client(topic_arn: str) -> Any:
    """In the Region of the topic, which its ARN names."""
    parts = topic_arn.split(":")
    return boto3.client("sns", region_name=parts[3] if len(parts) > 3 else None, config=_config())


def _failure(error: BotoCoreError | ClientError) -> CutFailedError:
    if isinstance(error, ClientError):
        return CutFailedError(str(error.response.get("Error", {}).get("Code", "ClientError")))
    return CutFailedError(type(error).__name__)


class SiteDistribution:
    def __init__(self, client: Any, distribution_id: str) -> None:
        self._client = client
        self._id = distribution_id

    def disable(self) -> bool:
        """Saves the configuration that was just read with only `Enabled` changed, and only if it is still the same
        version: a change made in between makes it fail, and the retry reads again."""
        try:
            read = self._client.get_distribution_config(Id=self._id)
            config = read["DistributionConfig"]
            if not config["Enabled"]:
                return False
            self._client.update_distribution(
                Id=self._id, IfMatch=read["ETag"], DistributionConfig=config | {"Enabled": False}
            )
        except (ClientError, BotoCoreError) as error:
            raise _failure(error) from None
        return True


class TopicNotice:
    def __init__(self, client: Any, topic_arn: str) -> None:
        self._client = client
        self._topic = topic_arn

    def site_disabled(self) -> None:
        try:
            self._client.publish(TopicArn=self._topic, Subject=SUBJECT, Message=MESSAGE)
        except (ClientError, BotoCoreError) as error:
            raise _failure(error) from None
