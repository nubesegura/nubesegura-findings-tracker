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
    "branch": "main",
    "workflows": {tool.value: WORKFLOW for tool in Tool},
    "epoch": 1,
    "test": True,
    "test_until": "2027-01-31",
}


def registry_of(*entries: dict[str, Any]) -> bytes:
    return json.dumps({"repository_owner_id": 7, "repositories": list(entries)}).encode()


def test_the_committed_list_has_the_pilots_and_no_test_sender() -> None:
    registry = load_registry(CONFIG)

    # Only public repositories send.
    listed = [(r.name, r.private, r.test_until, r.stream_key) for r in registry.repositories]
    assert listed == [
        ("nubesegura-aws-cfn-hooks", False, None, "1506518229"),
        ("nubesegura-findings-honeypot-software", False, None, "1516158196"),
        ("nubesegura-findings-honeypot-infra", False, None, "1516158250"),
        ("nubesegura-controls-portal", False, None, "1506518280"),
        ("nubesegura-findings-honeypot-image", False, None, "1521247574"),
    ]
    assert [(r.branch, r.epoch) for r in registry.repositories] == [("main", 1)] * 5
    tools = [set(r.workflows) for r in registry.repositories]
    code = {Tool.CHECKOV, Tool.PIP_AUDIT, Tool.GITLEAKS}
    assert tools == [code, {Tool.PIP_AUDIT, Tool.GITLEAKS}, {Tool.CHECKOV}, code, {Tool.ECR}]
    # The removed test sender is refused.
    assert registry.find(registry.repository_owner_id, 1509550041, date(2026, 12, 1)) is None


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
        ({"branch": None}, "repositories[].branch"),
        ({"branch": "Develop"}, "repositories[].branch"),
        ({"branch": "refs/heads/main"}, "repositories[].branch"),
        ({"branch": ["main"]}, "repositories[].branch"),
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
