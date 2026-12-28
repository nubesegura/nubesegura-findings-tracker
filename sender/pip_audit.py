"""pip-audit of every requirement file that git tracks. Nothing is installed (design 3.4)."""

import json
import re
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from findings_tracker.domain.identity import package_name
from findings_tracker.domain.report import (
    NOT_A_PACKAGE_NAME,
    FailureReason,
    PipAuditFinding,
    PipAuditNotEvaluated,
    Tool,
)
from sender.evidence import Run, ScanFailed, execute
from sender.fields import pip_audit_finding, report

# One line each: the requirements file, the identifier and, in a comment, its deviation and review date.
IGNORE_FILE = ".github/pip-audit-ignore.txt"
AUDIT_SECONDS = 600
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_PINNED = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?[ \t]*==[ \t]*([^\s;\\#=]+)", re.MULTILINE)
# pip-audit follows an included file, but what it leaves out there cannot be told.
_INCLUDE = re.compile(r"^[ \t]*(?:-r|--requirement)", re.MULTILINE)


def _pair(name: str, version: str) -> tuple[str, str]:
    """A pinned or audited package, without the leading zeros that pip-audit drops from a version."""
    return package_name(name), re.sub(r"(?<![0-9])0+(?=[0-9])", "", version.lower())


def requirement_files(tracked: Sequence[str]) -> list[str]:
    """`requirements*.txt` and Python locks; a `.txt` with a `.lock` of its name is contained in the lock."""
    found = []
    for name in tracked:
        file = PurePosixPath(name).name
        if file.startswith("requirements") and file.endswith(".txt"):
            if f"{name.removesuffix('.txt')}.lock" not in tracked:
                found.append(name)
        elif "requirements" in file and file.endswith(".lock"):
            found.append(name)
    return sorted(found)


def _ignored(repository: Path) -> dict[str, list[str]]:
    path = repository / IGNORE_FILE
    found: dict[str, list[str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines() if path.is_file() else []:
        words = line.partition("#")[0].split()
        if not words:
            continue
        if len(words) != 2 or not _IDENTIFIER.fullmatch(words[1]):
            raise ScanFailed(FailureReason.SETUP_FAILED)
        found.setdefault(words[0], []).extend(("--ignore-vuln", words[1]))
    return found


def _audit(command: list[str], folder: Path, run: Run) -> list[dict[str, Any]]:
    """The dependencies of one file. The tool ends with 1 only when it found a vulnerability."""
    done = execute(command, seconds=AUDIT_SECONDS, cwd=folder, run=run)
    try:
        packages: list[dict[str, Any]] = json.loads(done.stdout)["dependencies"]
        vulnerable = any([package["vulns"] for package in packages if "skip_reason" not in package])
    except ValueError, KeyError, TypeError:
        raise ScanFailed(FailureReason.FILE_NOT_AUDITED) from None
    if done.returncode != int(vulnerable):
        raise ScanFailed(FailureReason.FILE_NOT_AUDITED)
    return packages


def scan(python: str, repository: Path, tracked: Sequence[str], *, run: Run = subprocess.run) -> bytes:
    """`python` is the interpreter that has pip-audit installed."""
    tool = [python, "-I", "-m", "pip_audit"]
    ignored = _ignored(repository)
    targets, findings, not_evaluated = [], list[PipAuditFinding](), list[PipAuditNotEvaluated]()
    with tempfile.TemporaryDirectory() as scratch:
        folder = Path(scratch)
        version = execute([*tool, "--version"], seconds=AUDIT_SECONDS, cwd=folder, run=run).stdout.split()
        if len(version) != 2:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        for name in requirement_files(tracked):
            path = (repository / name).resolve()
            command = [*tool, "--disable-pip", "--format", "json", "--progress-spinner", "off", "-r", str(path)]
            text = path.read_text(encoding="utf-8-sig")
            if _INCLUDE.search(text):
                raise ScanFailed(FailureReason.FILE_NOT_AUDITED)
            packages = _audit(command + ignored.get(name, []), folder, run)
            audited = [package for package in packages if "skip_reason" not in package]
            findings += [pip_audit_finding(name, package, found) for package in audited for found in package["vulns"]]
            # pip-audit leaves out without a word a package whose marker is not of this Python or system.
            seen = {_pair(package["name"], package["version"]) for package in audited}
            skipped = {package_name(package["name"]) for package in packages if "skip_reason" in package}
            # For some requirements the tool gives the whole line as the name, and a line can hold a credential.
            if any(re.search(NOT_A_PACKAGE_NAME, each) for each in skipped):
                raise ScanFailed(FailureReason.FILE_NOT_AUDITED)
            skipped |= {package for package, version in {_pair(*found) for found in _PINNED.findall(text)} - seen}
            not_evaluated += [{"file": name, "name": package} for package in sorted(skipped)]
            targets.append({"path": name, "packages": len(audited)})
    content = {"targets": targets, "findings": findings, "not_evaluated": not_evaluated, "not_scanned": []}
    return report(Tool.PIP_AUDIT, version[1], content)
