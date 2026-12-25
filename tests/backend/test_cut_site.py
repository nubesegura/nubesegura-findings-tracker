"""The automatic cut of the site (design 11.1): only this alarm, only in ALARM, only `Enabled`."""

import copy
import importlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from botocore.stub import ANY, Stubber

from findings_tracker.adapters.distribution import create_distribution_client, create_notice_client
from findings_tracker.application.cut_site import CutFailedError
from services.cutoff.app import App, build

ACCOUNT = "0" * 12
ALARM = f"arn:aws:cloudwatch:us-east-1:{ACCOUNT}:alarm:sample-downloads"
TOPIC = f"arn:aws:sns:us-east-2:{ACCOUNT}:sample-alerts"
SITE = "ESAMPLE"
ENVIRON = {"ALARM_ARN": ALARM, "DISTRIBUTION_ID": SITE, "ALERTS_TOPIC_ARN": TOPIC}
CONFIG: dict[str, Any] = {
    "CallerReference": "sample",
    "Comment": "site",
    "Enabled": True,
    "Origins": {"Quantity": 1, "Items": [{"Id": "site", "DomainName": "sample.invalid"}]},
    "DefaultCacheBehavior": {"TargetOriginId": "site", "ViewerProtocolPolicy": "redirect-to-https"},
    "PriceClass": "PriceClass_100",
}


def alarm(state: str = "ALARM", arn: str = ALARM) -> dict[str, Any]:
    return {"Records": [{"Sns": {"Message": json.dumps({"AlarmArn": arn, "NewStateValue": state})}}]}


@dataclass
class Cloud:
    site: Stubber
    topic: Stubber
    app: App

    def reads(self, enabled: bool = True) -> None:
        config = copy.deepcopy(CONFIG) | {"Enabled": enabled}
        self.site.add_response("get_distribution_config", {"DistributionConfig": config, "ETag": "V1"}, {"Id": SITE})

    def update(self) -> dict[str, Any]:
        return {"Id": SITE, "IfMatch": "V1", "DistributionConfig": CONFIG | {"Enabled": False}}


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> Iterator[Cloud]:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    site, topic = create_distribution_client(), create_notice_client(TOPIC)
    with Stubber(site) as site_stub, Stubber(topic) as topic_stub:
        yield Cloud(site_stub, topic_stub, build(ENVIRON, site, topic))
        site_stub.assert_no_pending_responses()
        topic_stub.assert_no_pending_responses()


def test_the_alarm_disables_the_site_and_says_it(cloud: Cloud) -> None:
    cloud.reads()
    cloud.site.add_response("update_distribution", {}, cloud.update())
    published = {"TopicArn": TOPIC, "Subject": "findings tracker: site disabled"}
    cloud.topic.add_response("publish", {}, published | {"Message": ANY})

    cloud.app(alarm())


@pytest.mark.parametrize(
    "event",
    [
        alarm("OK"),
        alarm("INSUFFICIENT_DATA"),
        alarm(arn=ALARM + "-other"),
        {"Records": [{"Sns": {"Message": "not JSON"}}]},
        {"Records": [{"Sns": {"Message": "[]"}}]},
        {},
    ],
    ids=["ok", "no-data", "other-alarm", "text", "list", "empty"],
)
def test_anything_else_touches_nothing(cloud: Cloud, event: dict[str, Any]) -> None:
    cloud.app(event)


def test_a_disabled_site_stays_as_it_is(cloud: Cloud) -> None:
    cloud.reads(enabled=False)

    cloud.app(alarm())


@pytest.mark.parametrize("code", ["PreconditionFailed", "AccessDenied"])
def test_an_old_version_or_a_refusal_fails_the_invocation(cloud: Cloud, code: str) -> None:
    cloud.reads()
    cloud.site.add_client_error("update_distribution", code, expected_params=cloud.update())

    with pytest.raises(CutFailedError, match=code):
        cloud.app(alarm())


def test_a_message_that_is_not_sent_fails_the_invocation(cloud: Cloud) -> None:
    cloud.reads()
    cloud.site.add_response("update_distribution", {}, cloud.update())
    cloud.topic.add_client_error("publish", "AuthorizationError")

    with pytest.raises(CutFailedError, match="AuthorizationError"):
        cloud.app(alarm())


def test_a_wrong_configuration_fails_every_event_and_the_handler_is_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in (ENVIRON | {"AWS_DEFAULT_REGION": "us-east-2"}).items():
        monkeypatch.setenv(name, value)
    handler = importlib.import_module("services.cutoff.handler")
    handler.lambda_handler(alarm("OK"), None)

    with pytest.raises(Exception, match="ALARM_ARN"):
        build({})(alarm())
