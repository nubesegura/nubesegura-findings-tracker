"""The conditional write of a report, against the S3 model of botocore."""

from typing import Any

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber

from findings_tracker.adapters.report_store import S3ReportStore, create_client
from findings_tracker.application.receive import StoreUnavailableError

KEY = "reports/11/gitleaks/0001-0000000005-0001.json.gz"
PUT = {"Bucket": "sample-bucket", "Key": KEY, "Body": b"data", "Metadata": {"run-id": "9"}, "IfNoneMatch": "*"}


def client() -> Any:
    return boto3.client("s3", region_name="us-east-2")


def create(found: Any) -> bool:
    return S3ReportStore(found, "sample-bucket").create(KEY, b"data", {"run-id": "9"})


@pytest.mark.parametrize(("error", "status", "created"), [(None, 200, True), ("PreconditionFailed", 412, False)])
def test_the_object_is_written_only_if_it_does_not_exist(error: str | None, status: int, created: bool) -> None:
    found = client()
    with Stubber(found) as stub:
        if error:
            stub.add_client_error("put_object", error, http_status_code=status, expected_params=PUT)
        else:
            stub.add_response("put_object", {}, PUT)

        assert create(found) is created


@pytest.mark.parametrize("code", ["AccessDenied", "ConditionalRequestConflict", "SlowDown"])
def test_any_other_answer_is_an_unavailable_store(code: str) -> None:
    found = client()
    with Stubber(found) as stub:
        stub.add_client_error("put_object", code, expected_params=PUT)

        with pytest.raises(StoreUnavailableError) as caught:
            create(found)

    assert str(caught.value) == "store_unavailable"


def test_a_connection_failure_is_an_unavailable_store() -> None:
    class Unreachable:
        def put_object(self, **_: object) -> None:
            raise EndpointConnectionError(endpoint_url="https://example.invalid")

    with pytest.raises(StoreUnavailableError):
        create(Unreachable())


def test_the_client_has_bounded_timeouts_and_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")

    config = create_client().meta.config

    assert (config.connect_timeout, config.read_timeout, config.retries["total_max_attempts"]) == (2, 4, 2)
