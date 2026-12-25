"""The three calls to the Identity Store, against the service model of the SDK."""

from collections.abc import Iterator
from typing import Any

import pytest
from botocore.exceptions import ReadTimeoutError
from botocore.stub import Stubber

from findings_tracker.adapters.identity_store import IdentityStoreDirectory, create_client
from findings_tracker.application.authorize import DirectoryUser, IdentityUnavailableError

STORE, USER, GROUP = "d-sample", "user-1", "group-secops"
ARN = f"arn:aws:identitystore:::user/{'sample'.rjust(40, '0')}"
ID_REQUEST = {
    "IdentityStoreId": STORE,
    "AlternateIdentifier": {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": "sample"}},
}
MEMBER_REQUEST = {"IdentityStoreId": STORE, "MemberId": {"UserId": USER}, "GroupIds": [GROUP]}


@pytest.fixture
def stubbed(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Stubber, IdentityStoreDirectory]]:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    client = create_client()
    with Stubber(client) as stubber:
        yield stubber, IdentityStoreDirectory(client, STORE)
        stubber.assert_no_pending_responses()


def found(stubber: Stubber, status: str | None = "ENABLED") -> None:
    stubber.add_response("get_user_id", {"IdentityStoreId": STORE, "UserId": USER, "UserArn": ARN}, ID_REQUEST)
    user: dict[str, Any] = {
        "IdentityStoreId": STORE,
        "UserId": USER,
        "UserArn": ARN,
        "Revision": "1",
        "UserName": "sample",
    }
    if status:
        user["UserStatus"] = status
    stubber.add_response("describe_user", user, {"IdentityStoreId": STORE, "UserId": USER})


def membership(stubber: Stubber, *results: dict[str, Any]) -> None:
    stubber.add_response("is_member_in_groups", {"Results": list(results)}, MEMBER_REQUEST)


@pytest.mark.parametrize("exists", [True, False])
def test_the_live_membership_of_an_enabled_user(stubbed: tuple[Stubber, IdentityStoreDirectory], exists: bool) -> None:
    stubber, directory = stubbed
    found(stubber)
    membership(stubber, {"GroupId": GROUP, "MembershipExists": exists})

    assert directory.find_user("sample", GROUP) == DirectoryUser("sample", True, exists)


def test_a_disabled_user_is_not_asked_for_groups(stubbed: tuple[Stubber, IdentityStoreDirectory]) -> None:
    stubber, directory = stubbed
    found(stubber, "DISABLED")

    assert directory.find_user("sample", GROUP) == DirectoryUser("sample", False, False)


def test_an_unknown_user_is_nobody(stubbed: tuple[Stubber, IdentityStoreDirectory]) -> None:
    stubber, directory = stubbed
    stubber.add_client_error("get_user_id", "ResourceNotFoundException", modeled_fields={"ResourceType": "USER"})

    assert directory.find_user("sample", GROUP) is None


@pytest.mark.parametrize(
    ("code", "fields"),
    [
        ("ResourceNotFoundException", {"ResourceType": "IDENTITY_STORE"}),
        ("AccessDeniedException", {}),
        ("ThrottlingException", {}),
    ],
)
def test_an_error_of_the_store_is_not_a_refusal(
    stubbed: tuple[Stubber, IdentityStoreDirectory], code: str, fields: dict[str, str]
) -> None:
    stubber, directory = stubbed
    stubber.add_client_error("get_user_id", code, modeled_fields=fields)

    with pytest.raises(IdentityUnavailableError, match=code):
        directory.find_user("sample", GROUP)


@pytest.mark.parametrize("results", [[], [{"GroupId": GROUP}]])
def test_an_incomplete_answer_is_not_a_refusal(
    stubbed: tuple[Stubber, IdentityStoreDirectory], results: list[dict[str, Any]]
) -> None:
    stubber, directory = stubbed
    found(stubber)
    membership(stubber, *results)

    with pytest.raises(IdentityUnavailableError):
        directory.find_user("sample", GROUP)


def test_a_user_without_status_is_an_error(stubbed: tuple[Stubber, IdentityStoreDirectory]) -> None:
    stubber, directory = stubbed
    found(stubber, None)

    with pytest.raises(IdentityUnavailableError, match="UserStatusMissing"):
        directory.find_user("sample", GROUP)


class OddStatusClient:
    """A user whose status is neither of the two of today. It has no `is_member_in_groups` to call."""

    def get_user_id(self, **_: object) -> dict[str, str]:
        return {"UserId": USER}

    def describe_user(self, **_: object) -> dict[str, str]:
        return {"UserName": "sample", "UserStatus": "SUSPENDED"}


def test_only_an_enabled_user_is_enabled() -> None:
    directory = IdentityStoreDirectory(OddStatusClient(), STORE)

    assert directory.find_user("sample", GROUP) == DirectoryUser("sample", False, False)


def test_the_membership_of_another_group_does_not_count(stubbed: tuple[Stubber, IdentityStoreDirectory]) -> None:
    stubber, directory = stubbed
    found(stubber)
    membership(stubber, {"GroupId": "group-other", "MembershipExists": True})

    with pytest.raises(IdentityUnavailableError, match="IncompleteMembershipAnswer"):
        directory.find_user("sample", GROUP)


class SlowClient:
    """Every call times out after `seconds` of the clock."""

    def __init__(self, seconds: float) -> None:
        self.now, self.seconds, self.calls = 0.0, seconds, 0

    def get_user_id(self, **_: object) -> None:
        self.calls += 1
        self.now += self.seconds
        raise ReadTimeoutError(endpoint_url="https://sample.invalid")


@pytest.mark.parametrize(("seconds", "attempts"), [(1.0, 2), (5.0, 1)])
def test_the_retries_stay_inside_the_budget(seconds: float, attempts: int) -> None:
    client = SlowClient(seconds)

    with pytest.raises(IdentityUnavailableError, match="ReadTimeoutError"):
        IdentityStoreDirectory(client, STORE, lambda: client.now).find_user("sample", GROUP)

    assert client.calls == attempts


def test_the_client_has_short_timeouts_and_no_retries_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-2")
    config = create_client().meta.config

    assert (config.connect_timeout, config.read_timeout, config.retries["total_max_attempts"]) == (0.5, 1.0, 1)
