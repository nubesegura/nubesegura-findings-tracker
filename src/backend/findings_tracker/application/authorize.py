"""Who may read the portal: only an enabled user that is in the group `SecOps` now (design 7.1, criteria 5.2, 5.4).

The groups are read live, never from the token, and a decision is kept for a short time.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

# A removed user keeps the access for this long at most.
CACHE_SECONDS = 300
CACHE_ENTRIES = 1000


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
    def __init__(
        self, directory: Directory, group_id: str, clock: Callable[[], float], max_entries: int = CACHE_ENTRIES
    ) -> None:
        self._directory = directory
        self._group_id = group_id
        self._clock = clock
        self._max_entries = max_entries
        self._cache: dict[str, tuple[float, bool]] = {}

    def allows(self, user_name: str) -> bool:
        """For the exact user name. A failure of the directory is raised, never kept."""
        now = self._clock()
        cached = self._cache.get(user_name)
        # A clock that went back before the decision makes the entry useless, not longer.
        if cached is not None and cached[0] <= now < cached[0] + CACHE_SECONDS:
            return cached[1]
        user = self._directory.find_user(user_name, self._group_id)
        # A directory that ignores case must not turn one user name into another.
        allowed = user is not None and user.user_name == user_name and user.enabled and user.member
        self._cache.pop(user_name, None)
        if len(self._cache) >= self._max_entries:
            del self._cache[next(iter(self._cache))]
        self._cache[user_name] = (now, allowed)
        return allowed
