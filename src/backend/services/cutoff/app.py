"""The message of the alarm and the composition of the function that cuts the site.

A failure is raised: the invocation is retried and then goes to the failure destination, which tells the owner.
"""

import json
import logging
from collections.abc import Callable, Mapping
from typing import Any

from findings_tracker.adapters import distribution
from findings_tracker.application.cut_site import CutFailedError, CutSite
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, required

App = Callable[[object], None]


def _alarm(event: object) -> tuple[object, object]:
    """The ARN and the state of the CloudWatch alarm inside the message of SNS; `None` for anything else."""
    try:
        message = json.loads(event["Records"][0]["Sns"]["Message"])  # type: ignore[index]
        return message["AlarmArn"], message["NewStateValue"]
    except KeyError, IndexError, TypeError, ValueError, RecursionError:
        return None, None


def _app(log: logging.Logger, cut: CutSite) -> App:
    def app(event: object) -> None:
        try:
            result = cut(*_alarm(event))
        except CutFailedError as error:
            log.error("cut", extra={"result": "failed", "reason": str(error)})
            raise
        log.info("cut", extra={"result": result.value})

    return app


def build(environ: Mapping[str, str], site: Any = None, topic: Any = None) -> App:
    """Wire the function at cold start. With a wrong configuration every event fails, so the owner hears of it."""
    log = configure_logging("cutoff")
    try:
        alarm_arn = required(environ, "ALARM_ARN")
        distribution_id = required(environ, "DISTRIBUTION_ID")
        topic_arn = required(environ, "ALERTS_TOPIC_ARN")
    except ConfigurationError as error:
        variable = error.variable
        log.error("configuration_error", extra={"variable": variable})

        def closed(event: object) -> None:
            raise ConfigurationError(variable)

        return closed
    site = site or distribution.create_distribution_client()
    topic = topic or distribution.create_notice_client(topic_arn)
    cut = CutSite(
        alarm_arn,
        distribution.SiteDistribution(site, distribution_id),
        distribution.TopicNotice(topic, topic_arn),
    )
    return _app(log, cut)
