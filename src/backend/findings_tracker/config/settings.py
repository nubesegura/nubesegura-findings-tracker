"""The settings of the functions, checked at cold start."""

import json
from collections.abc import Mapping
from pathlib import Path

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
