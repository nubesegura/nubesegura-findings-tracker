"""The settings of the functions, checked at cold start."""

import json
import re
from collections.abc import Collection, Mapping
from pathlib import Path

from findings_tracker.domain.hook_exceptions import CatalogError, HookControl, load_controls
from findings_tracker.domain.registry import Registry, RegistryError, load_registry


class ConfigurationError(Exception):
    """A variable is missing or wrong. It carries its name and never its value."""

    def __init__(self, variable: str) -> None:
        super().__init__(variable)
        self.variable = variable


def required(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "")
    if not value:
        raise ConfigurationError(name)
    return value


def registry_of(environ: Mapping[str, str]) -> Registry:
    """The list of repositories in the file that `REGISTRY_FILE` names."""
    try:
        return load_registry(Path(required(environ, "REGISTRY_FILE")).read_bytes())
    except OSError, RegistryError:
        raise ConfigurationError("REGISTRY_FILE") from None


def private_names_of(environ: Mapping[str, str]) -> Mapping[int, str]:
    """The names of the private repositories by numeric ID, from the JSON of `PRIVATE_REPOSITORY_NAMES`."""
    variable = "PRIVATE_REPOSITORY_NAMES"
    try:
        loaded = json.loads(required(environ, variable))
        if not isinstance(loaded, dict) or not all(isinstance(name, str) for name in loaded.values()):
            raise ConfigurationError(variable)
        return {int(repository_id): name for repository_id, name in loaded.items()}
    except ValueError:
        raise ConfigurationError(variable) from None


_TABLE_ARN = r"arn:[a-z-]+:dynamodb:[a-z0-9-]+:[0-9]{12}:table/[A-Za-z0-9._-]{3,255}"


def hooks_table_of(environ: Mapping[str, str], modes: Collection[str]) -> str | None:
    """The complete ARN of the table of the hooks, or `None` while their exceptions are off. `modes` are the values of
    `HOOKS_EXCEPTIONS` that turn them on for this function."""
    mode = environ.get("HOOKS_EXCEPTIONS", "")
    if mode in ("", "off"):
        return None
    if mode not in modes:
        raise ConfigurationError("HOOKS_EXCEPTIONS")
    table = required(environ, "HOOKS_TABLE")
    if not re.fullmatch(_TABLE_ARN, table):
        raise ConfigurationError("HOOKS_TABLE")
    return table


def hook_controls_of(environ: Mapping[str, str]) -> Mapping[str, HookControl]:
    """The controls of the hooks, from the file that the layer carries next to the list of repositories."""
    path = Path(required(environ, "REGISTRY_FILE")).with_name("hook-controls.json")
    try:
        return load_controls(path.read_bytes())
    except OSError, CatalogError:
        raise ConfigurationError("hook-controls.json") from None
