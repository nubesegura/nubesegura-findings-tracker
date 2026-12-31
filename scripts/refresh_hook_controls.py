"""Rewrite `config/hook-controls.json`, the copy of the public controls of the hooks (design-hooks 5.4).

Run it from the root of this repository when a control is added, removed or renamed in `nubesegura-aws-cfn-hooks`,
after fetching that repository, and send the change in a pull request:

    python scripts/refresh_hook_controls.py <path of the checkout of nubesegura-aws-cfn-hooks>
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REFERENCE = "origin/main"
TARGET = Path(__file__).parents[1] / "config/hook-controls.json"


def _git(checkout: str, *arguments: str) -> str:
    command = ["git", "-C", checkout, *arguments]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout  # noqa: S603 - fixed program


def _entry(record: dict[str, Any]) -> dict[str, object]:
    return {
        "id": record["id"],
        "title": record["title"],
        "regions": record["regions"],
        "whole_stack": record["resources"]["cloudformation"]["type"] == "AWS::CloudFormation::Stack",
    }


def main(checkout: str) -> None:
    commit = _git(checkout, "rev-parse", REFERENCE).strip()
    files = _git(checkout, "ls-tree", "--name-only", commit, "controls/").split()
    records = [json.loads(_git(checkout, "show", f"{commit}:{name}")) for name in sorted(files)]
    controls = [_entry(record) for record in records if "hook" in record["engines"]]
    content = json.dumps({"commit": commit, "controls": controls}, indent=2) + "\n"
    TARGET.write_bytes(content.encode())


if __name__ == "__main__":
    main(sys.argv[1])
