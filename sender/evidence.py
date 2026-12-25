"""How the tools of a scan are run and how a scan fails (design 3.5): with a closed reason, never with a text."""

import os
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path

from findings_tracker.domain.report import FailureReason

# The only variables a tool gets: never the token of the job, the address of the reception or another secret.
SAFE_VARIABLES = ("PATH", "HOME", "LANG")
GIT_SECONDS = 60

type Run = Callable[..., subprocess.CompletedProcess[str]]


class ScanFailed(Exception):
    def __init__(self, reason: FailureReason) -> None:
        super().__init__(reason)
        self.reason = reason


def execute(
    command: list[str], *, seconds: float, cwd: Path, extra: Mapping[str, str] | None = None, run: Run = subprocess.run
) -> subprocess.CompletedProcess[str]:
    """One tool with a limit of time. Its output is only returned, never printed."""
    environment = {name: os.environ[name] for name in SAFE_VARIABLES if name in os.environ} | dict(extra or {})
    try:
        return run(command, capture_output=True, text=True, timeout=seconds, check=False, cwd=cwd, env=environment)
    except subprocess.TimeoutExpired:
        raise ScanFailed(FailureReason.TIMEOUT) from None
    except OSError:
        raise ScanFailed(FailureReason.SETUP_FAILED) from None


def tracked_files(repository: Path) -> list[str]:
    done = execute(["git", "-C", str(repository), "ls-files", "-z"], seconds=GIT_SECONDS, cwd=repository)
    if done.returncode:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    return [name for name in done.stdout.split("\0") if name]
