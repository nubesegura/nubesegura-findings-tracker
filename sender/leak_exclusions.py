"""The exclusions of `.gitleaksignore` (design 4.6). Both scans run without the file and the step applies it."""

import re
from collections.abc import Sequence

from findings_tracker.domain.report import GitleaksExclusion, GitleaksFinding

IGNORE_FILE = ".gitleaksignore"
# `commit:file:rule:line`. A line without a commit would hide a leak in any commit, so it is not applied.
_LINE = re.compile(r"([0-9a-f]{40}):([^\x00-\x1f\x7f]{1,1024}):([^:\x00-\x1f\x7f]{1,256}):([0-9]{1,7})")


def read_exclusions(text: str) -> list[GitleaksExclusion]:
    found: dict[tuple[str, str, str, int], GitleaksExclusion] = {}
    for line in text.splitlines():
        match = _LINE.fullmatch(line.strip())
        if not match or match[2].startswith("/") or ".." in match[2].split("/"):
            continue
        commit, file, rule, number = match[1], match[2], match[3], int(match[4])
        found[commit, file, rule, number] = {"commit": commit, "file": file, "rule_id": rule, "line": number}
    return list(found.values())


def apply_exclusions(rows: Sequence[GitleaksFinding], exclusions: Sequence[GitleaksExclusion]) -> list[GitleaksFinding]:
    """The rows that are not excluded. A value whose rows of the history are all excluded is also out of the files."""
    excluded = {(e["commit"], e["file"], e["rule_id"], e["line"]) for e in exclusions}
    kept = [row for row in rows if (row["commit"], row["file"], row["rule_id"], row["line"]) not in excluded]
    of_history = {(row["rule_id"], row["value"]) for row in rows if row["scan"] == "history"}
    of_history -= {(row["rule_id"], row["value"]) for row in kept if row["scan"] == "history"}
    return [row for row in kept if (row["rule_id"], row["value"]) not in of_history]
