"""The list of registered repositories (`config/repositories.json`).

This repository is public: a private repository is listed only by its numeric ID, without a name.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

from findings_tracker.domain.report import (
    Choice,
    ListOf,
    Number,
    Record,
    ShapeError,
    Text,
    Tool,
    load_json,
)

_ID = Number(minimum=1, maximum=10**12)
_WORKFLOW = Text(forbidden=r"^(?!\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$)|[\x00-\x1f]")
_ENTRY = Record(
    {
        "repository_id": _ID,
        "visibility": Choice(("public", "private")),
        "name": Text(max_length=100, forbidden=r"[^A-Za-z0-9._-]"),
        # The one branch that sends: two would open and close the same finding in turns.
        "branch": Choice(("main", "develop")),
        "workflows": Record({tool.value: _WORKFLOW for tool in Tool}, optional=frozenset(t.value for t in Tool)),
        "epoch": Number(minimum=1, maximum=9999),
        "allow_empty": ListOf(Choice((Tool.CHECKOV.value, Tool.PIP_AUDIT.value, Tool.ECR.value))),
        "test": Choice((True, False)),
        "test_until": Text(max_length=10, min_length=10, forbidden=r"[^0-9-]"),
        # The tools whose pipelines ask this portal for their exceptions; it permits nothing.
        "exceptions_api": ListOf(Choice((Tool.CHECKOV.value, Tool.PIP_AUDIT.value, Tool.GITLEAKS.value))),
    },
    optional=frozenset({"name", "allow_empty", "test", "test_until", "exceptions_api"}),
)
_REGISTRY = Record({"repository_owner_id": _ID, "repositories": ListOf(_ENTRY)})


class RegistryError(Exception):
    """A wrong list: only the path of the field, never its value."""

    code = "bad_registry"

    def __init__(self, path: str) -> None:
        super().__init__(f"{self.code} at {path}")
        self.path = path


@dataclass(frozen=True)
class Repository:
    repository_id: int
    name: str | None
    # One registered workflow file for each expected tool.
    workflows: Mapping[Tool, str]
    epoch: int
    allow_empty: frozenset[Tool]
    # Only the test sender has it: the last day (UTC) on which it is accepted.
    test_until: date | None
    # The only branch whose reports are accepted.
    branch: str
    exceptions_api: frozenset[Tool] = frozenset()

    @property
    def private(self) -> bool:
        return self.name is None

    @property
    def stream_key(self) -> str:
        """The repository in object and table keys; test data never mixes with real scans."""
        return f"T{self.repository_id}" if self.test_until else str(self.repository_id)


@dataclass(frozen=True)
class Registry:
    repository_owner_id: int
    repositories: tuple[Repository, ...]

    def find(self, repository_owner_id: int, repository_id: int, today: date) -> Repository | None:
        """The repository that may send today, if it is listed."""
        if repository_owner_id != self.repository_owner_id:
            return None
        for repository in self.repositories:
            if repository.repository_id == repository_id:
                expired = repository.test_until is not None and today > repository.test_until
                return None if expired else repository
        return None


def _repository(entry: Mapping[str, Any]) -> Repository:
    workflows = {Tool(tool): path for tool, path in entry["workflows"].items()}
    allow_empty = frozenset(Tool(tool) for tool in entry.get("allow_empty", []))
    if not workflows:
        raise RegistryError("repositories[].workflows")
    if ("name" in entry) != (entry["visibility"] == "public"):
        raise RegistryError("repositories[].name")
    if not allow_empty <= workflows.keys():
        raise RegistryError("repositories[].allow_empty[]")
    if ("test_until" in entry) != entry.get("test", False):
        raise RegistryError("repositories[].test_until")
    try:
        test_until = date.fromisoformat(entry["test_until"]) if "test_until" in entry else None
    except ValueError:
        raise RegistryError("repositories[].test_until") from None
    return Repository(
        repository_id=entry["repository_id"],
        name=entry.get("name"),
        workflows=workflows,
        epoch=entry["epoch"],
        allow_empty=allow_empty,
        test_until=test_until,
        branch=entry["branch"],
        exceptions_api=frozenset(Tool(tool) for tool in entry.get("exceptions_api", [])),
    )


def load_registry(data: bytes) -> Registry:
    try:
        loaded: Any = load_json(data)
        _REGISTRY.check(loaded, "$")
    except ValueError:
        raise RegistryError("$") from None
    except ShapeError as error:
        raise RegistryError(error.path) from None
    repositories = tuple(_repository(entry) for entry in loaded["repositories"])
    if len({repository.repository_id for repository in repositories}) != len(repositories):
        raise RegistryError("repositories[].repository_id")
    return Registry(loaded["repository_owner_id"], repositories)
