"""Live users and memberships from the IAM Identity Center Identity Store: three calls inside a time budget."""

import time
from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, HTTPClientError
from botocore.exceptions import ConnectionError as BotoConnectionError

from findings_tracker.application.authorize import DirectoryUser, IdentityUnavailableError

CONNECT_TIMEOUT_SECONDS = 0.5
READ_TIMEOUT_SECONDS = 1.0
ATTEMPTS_PER_CALL = 2
# For the whole lookup, so that the function still has time to answer its own 503.
LOOKUP_BUDGET_SECONDS = 6.0
_ATTEMPT_SECONDS = CONNECT_TIMEOUT_SECONDS + READ_TIMEOUT_SECONDS
_RETRYABLE_CODE = "InternalServerException"


def create_client() -> Any:
    # The SDK does not retry: its backoff sleeps have no deadline. The adapter retries within the budget.
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return boto3.client("identitystore", config=config)


def _code(error: ClientError) -> str:
    return str(error.response.get("Error", {}).get("Code", "ClientError"))


def _user_not_found(error: ClientError) -> bool:
    # A store that does not exist is a failure of the service, not an unknown user.
    not_found = _code(error) == "ResourceNotFoundException"
    return not_found and dict(error.response).get("ResourceType") != "IDENTITY_STORE"


def _failure(error: BotoCoreError | ClientError) -> IdentityUnavailableError:
    return IdentityUnavailableError(_code(error) if isinstance(error, ClientError) else type(error).__name__)


class IdentityStoreDirectory:
    def __init__(self, client: Any, identity_store_id: str, clock: Callable[[], float] = time.monotonic) -> None:
        self._client = client
        self._store = identity_store_id
        self._clock = clock

    def find_user(self, user_name: str, group_id: str) -> DirectoryUser | None:
        deadline = self._clock() + LOOKUP_BUDGET_SECONDS
        identifier = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": user_name}}
        try:
            user_id = self._call(deadline, "get_user_id", AlternateIdentifier=identifier)["UserId"]
            user = self._call(deadline, "describe_user", UserId=user_id)
        except ClientError as error:
            if _user_not_found(error):
                return None
            raise _failure(error) from None
        except BotoCoreError as error:
            raise _failure(error) from None
        name, status = user.get("UserName", ""), user.get("UserStatus")
        if status is None:
            # The field is optional in the API. Without it everybody is locked out: an error, not a refusal.
            raise IdentityUnavailableError("UserStatusMissing")
        if status != "ENABLED":
            return DirectoryUser(name, enabled=False, member=False)
        return DirectoryUser(name, enabled=True, member=self._member(deadline, user_id, group_id))

    def _member(self, deadline: float, user_id: str, group_id: str) -> bool:
        try:
            answer = self._call(deadline, "is_member_in_groups", MemberId={"UserId": user_id}, GroupIds=[group_id])
        except (BotoCoreError, ClientError) as error:
            raise _failure(error) from None
        for result in answer["Results"]:
            exists = result.get("MembershipExists")
            if result.get("GroupId") == group_id and isinstance(exists, bool):
                return exists
        raise IdentityUnavailableError("IncompleteMembershipAnswer")

    def _call(self, deadline: float, operation: str, **parameters: Any) -> Any:
        """Call the store, again after a transient failure; no attempt starts if it could end too late."""
        failure: Exception = IdentityUnavailableError("DeadlineExceeded")
        for _ in range(ATTEMPTS_PER_CALL):
            if deadline - self._clock() < _ATTEMPT_SECONDS:
                break
            try:
                return getattr(self._client, operation)(IdentityStoreId=self._store, **parameters)
            except (BotoConnectionError, HTTPClientError) as error:
                failure = error
            except ClientError as error:
                if _code(error) != _RETRYABLE_CODE:
                    raise
                failure = error
        raise failure
