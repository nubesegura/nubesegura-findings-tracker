"""The list of repositories: the committed one and what it refuses."""

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.domain.registry import RegistryError, load_registry
from findings_tracker.domain.report import Tool

CONFIG = (Path(__file__).parents[2] / "config/repositories.json").read_bytes()
WORKFLOW = ".github/workflows/reception-test.yml"
TEST_ENTRY = {
    "repository_id": 42,
    "visibility": "public",
    "name": "example-repository",
    "workflows": {tool.value: WORKFLOW for tool in Tool},
    "epoch": 1,
    "test": True,
    "test_until": "2027-01-31",
}


def registry_of(*entries: dict[str, Any]) -> bytes:
    return json.dumps({"repository_owner_id": 7, "repositories": list(entries)}).encode()


def test_the_committed_list_has_one_pilot_and_the_expired_test_sender() -> None:
    registry = load_registry(CONFIG)

    # Until the portal has its own address, only the public first pilot sends.
    listed = [(r.name, r.private, r.test_until) for r in registry.repositories]
    assert listed == [
        ("nubesegura-aws-cfn-hooks", False, None),
        ("nubesegura-findings-tracker", False, date(2026, 12, 26)),
    ]
    assert all(set(r.workflows) == set(Tool) for r in registry.repositories)
    assert set(registry.repositories[-1].workflows.values()) == {WORKFLOW}
    # The reception refuses the test sender; its history stays under its numbers.
    assert registry.find(registry.repository_owner_id, 1509550041, date(2026, 12, 27)) is None
    assert registry.repositories[-1].stream_key == "T1509550041"


def test_a_repository_is_found_by_its_numbers_until_the_end_of_its_test() -> None:
    registry = load_registry(registry_of(TEST_ENTRY))

    found = registry.find(7, 42, date(2027, 1, 31))

    assert found is not None
    assert found.stream_key == "T42"
    assert found.workflows[Tool.CHECKOV] == WORKFLOW
    assert registry.find(7, 42, date(2027, 2, 1)) is None
    assert registry.find(8, 42, date(2027, 1, 1)) is None
    assert registry.find(7, 43, date(2027, 1, 1)) is None


@pytest.mark.parametrize(
    ("change", "path"),
    [
        ({"visibility": "private"}, "repositories[].name"),
        ({"name": None}, "repositories[].name"),
        ({"repository_id": 0}, "repositories[].repository_id"),
        ({"allow_empty": ["gitleaks"]}, "repositories[].allow_empty[]"),
        ({"workflows": {}}, "repositories[].workflows"),
        ({"workflows": {"checkov": "other.yml"}}, "repositories[].workflows.checkov"),
        ({"workflows": {"checkov": WORKFLOW}, "allow_empty": ["pip-audit"]}, "repositories[].allow_empty[]"),
        ({"test_until": None}, "repositories[].test_until"),
        ({"test_until": "2027-02-30"}, "repositories[].test_until"),
        ({"test": False}, "repositories[].test_until"),
        ({"surprise": 1}, "repositories[]"),
    ],
)
def test_a_wrong_entry_is_refused(change: dict[str, Any], path: str) -> None:
    entry = {key: value for key, value in (TEST_ENTRY | change).items() if value is not None}

    with pytest.raises(RegistryError) as caught:
        load_registry(registry_of(entry))

    assert caught.value.path == path


def test_a_repository_cannot_be_listed_twice_and_the_file_must_be_json() -> None:
    for raw in (registry_of(TEST_ENTRY, TEST_ENTRY), b"not json"):
        with pytest.raises(RegistryError):
            load_registry(raw)
