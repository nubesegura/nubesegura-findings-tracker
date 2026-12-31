"""Who may read the portal: only an enabled user that is in the group `SecOps` now (design 7.1, criteria 5.2, 5.4).

The groups are read live on every call, never from the token, and no decision is stored (design 4).
"""

from dataclasses import dataclass
from typing import Protocol


class IdentityUnavailableError(Exception):
    """The directory could not be read. It carries only the code of the failure."""


@dataclass(frozen=True)
class DirectoryUser:
    user_name: str
    enabled: bool
    # Whether it is in the group that was asked for.
    member: bool


class Directory(Protocol):
    def find_user(self, user_name: str, group_id: str) -> DirectoryUser | None:
        """`None` when there is no such user. Raise IdentityUnavailableError when the directory cannot answer."""


class Authorizer:
    def __init__(self, directory: Directory, group_id: str) -> None:
        self._directory = directory
        self._group_id = group_id

    def allows(self, user_name: str) -> bool:
        """For the exact user name. A failure of the directory is raised."""
        user = self._directory.find_user(user_name, self._group_id)
        # A directory that ignores case must not turn one user name into another.
        return user is not None and user.user_name == user_name and user.enabled and user.member
