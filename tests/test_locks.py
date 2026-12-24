"""Every dependency lock is complete: each package has an exact version and a hash."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
# requirements-scan.txt comes from the security-scan template; sender/locks arrives with the sending step.
LOCKS = [
    ROOT / "requirements-dev.txt",
    ROOT / "src/backend/requirements.txt",
    ROOT / ".github/security-scan/requirements-scan.txt",
    *ROOT.glob("sender/locks/*.txt"),
]
OPTIONS = {"--only-binary :all:", "--no-binary actionlint-py"}
PIN = re.compile(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;]+)")


def entries(text: str) -> list[str]:
    """The lines as pip reads them: continuations joined, without comments and blank lines."""
    lines = text.replace("\\\n", " ").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def unlocked(text: str) -> list[str]:
    return [
        line
        for line in entries(text)
        if line not in OPTIONS and not (PIN.match(line) and re.search(r"--hash=sha256:[0-9a-f]{64}", line))
    ]


def pins(path: Path) -> dict[str, str]:
    found = (PIN.match(line) for line in entries(path.read_text(encoding="utf-8")))
    return {match[1].lower(): match[2] for match in found if match}


@pytest.mark.parametrize("lock", LOCKS, ids=lambda path: path.relative_to(ROOT).as_posix())
def test_every_line_of_a_lock_has_a_version_and_a_hash(lock: Path) -> None:
    text = lock.read_text(encoding="utf-8")

    assert pins(lock)
    assert unlocked(text) == []
    assert unlocked(text + "added==1.0\n") == ["added==1.0"]


def test_the_locks_hold_the_versions_that_were_asked_for() -> None:
    runtime = pins(ROOT / "src/backend/requirements.txt")
    development = pins(ROOT / "requirements-dev.txt")

    assert runtime == pins(ROOT / "src/backend/requirements.in")
    assert pins(ROOT / "requirements-dev.in").items() <= development.items()
    assert runtime.items() <= development.items()
