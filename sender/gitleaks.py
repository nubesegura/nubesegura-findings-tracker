"""gitleaks over the history of one commit and over its files, joined by the value of each leak (design 3.3 and 4.6).

Both scans run on disposable copies with the default rules: no `.gitleaks.toml` or `.gitleaksignore` of the repository
applies to them. gitleaks redacts every value; the step reads them from git, compares them in memory and only sends
their numbers.
"""

import functools
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from findings_tracker.domain.report import FailureReason, GitleaksFinding, Tool
from sender.evidence import GIT_SECONDS, Run, ScanFailed, execute
from sender.fields import report
from sender.leak_exclusions import IGNORE_FILE, apply_exclusions, read_exclusions
from sender.leak_values import Value, lines_with, read_value

SCAN_SECONDS = 900
# It could take rules or files away, and with them what was found (design 3.3).
CONFIG_FILE = ".gitleaks.toml"
LEAKS_FOUND = 10
# Attributes of the repository, as `-diff`, would hide files from the history: git reads them from an empty tree.
NO_ATTRIBUTES = {"GIT_ATTR_SOURCE": "4b825dc642cb6eb9a060e54bf8d69288fbee4904"}
# Any other line, as an error of git or a skipped file, means that not everything was read.
_EXPECTED_LOG = re.compile(r"\S+ (INF .*|WRN leaks found: \d+)")
_COMMITS = re.compile(r" INF (\d+) commits scanned")

type Git = Callable[..., subprocess.CompletedProcess[str]]
type Leak = tuple[str, Value]


def _git(folder: Path, run: Run) -> Git:
    """git with the output as its bytes, one character each: no decoding fails and a column counts bytes."""

    def git(*arguments: str, check: bool = True, stdin: str = "") -> subprocess.CompletedProcess[str]:
        def as_bytes(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
            done: Any = run(command, **options | {"text": False, "input": stdin.encode()})
            return subprocess.CompletedProcess(command, done.returncode, done.stdout.decode("latin-1"), "")

        done = execute(["git", "-C", str(folder), *arguments], seconds=GIT_SECONDS, cwd=folder, run=as_bytes)
        if check and done.returncode:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        return done

    return git


def _write_files(git: Git, commit: str, folder: Path) -> tuple[int, str]:
    """The files of the commit as git stores them, without the two of gitleaks: how many, and the text of exclusions."""
    entries: list[tuple[str, str]] = []
    for entry in git("ls-tree", "-r", "-z", commit).stdout.split("\0")[:-1]:
        described, _, name = entry.partition("\t")
        mode, _, object_id = described.split()
        # Only regular files: a link or a submodule has no content of its own.
        if mode.startswith("100"):
            entries.append((object_id, name.encode("latin-1").decode("utf-8")))
    output = git("cat-file", "--batch", stdin="".join(f"{object_id}\n" for object_id, _ in entries)).stdout
    position, count, ignored = 0, 0, ""
    for _, name in entries:
        start = output.index("\n", position) + 1
        end = start + int(output[position : start - 1].rsplit(" ", 1)[1])
        content, position = output[start:end], end + 1
        if name == IGNORE_FILE:
            ignored = content.encode("latin-1").decode("utf-8", "replace")
        if name in (IGNORE_FILE, CONFIG_FILE):
            continue
        if ".." in PurePosixPath(name).parts:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("latin-1"))
        count += 1
    return count, ignored


def _gitleaks(command: list[str], folder: Path, run: Run, exclude: bool) -> tuple[list[dict[str, Any]], str]:
    """The rows of one scan and its log. It fails unless everything was read."""
    options = ["--redact=100", "--exit-code", str(LEAKS_FOUND), "--no-banner", "--no-color"]
    options += ["--report-format", "json", "--report-path", "-"]
    options += [] if exclude else ["--ignore-gitleaks-allow"]
    done = execute([*command, *options], seconds=SCAN_SECONDS, cwd=folder, extra=NO_ATTRIBUTES, run=run)
    log = done.stderr.splitlines()
    if done.returncode not in (0, LEAKS_FOUND) or not all(_EXPECTED_LOG.fullmatch(line) for line in log):
        raise ScanFailed(FailureReason.TOOL_ERROR)
    rows: list[dict[str, Any]] = json.loads(done.stdout)
    if bool(rows) != (done.returncode == LEAKS_FOUND):
        raise ScanFailed(FailureReason.TOOL_ERROR)
    # The decoding passes repeat a row, at times without its end column: one row for each commit and place.
    places = {
        (row["Commit"], row["File"], row["StartLine"], row["StartColumn"], row["RuleID"]): row
        for row in sorted(rows, key=lambda row: row["EndColumn"])
    }
    return [places[place] for place in sorted(places)], done.stderr


class _Findings:
    """The rows of the report. A value has a number inside it, and nothing else of the value leaves."""

    def __init__(self, git: Git, commit: str) -> None:
        self.git, self.commit = git, commit
        self.numbers: dict[Leak, int] = {}
        self.rows: list[GitleaksFinding] = []
        self.content = functools.cache(self._content)

    def _content(self, commit: str, file: str) -> str | None:
        done = self.git("cat-file", "blob", f"{commit}:{file}", check=False)
        return None if done.returncode else done.stdout

    def _value(self, commit: str, row: dict[str, Any]) -> Value:
        content = self.content(commit, row["File"])
        if content is None:
            raise ScanFailed(FailureReason.VALUE_UNREADABLE)
        # A rule of the name alone, as for a `.p12`: another content in the same path is another value.
        if not row["StartLine"]:
            return Value(f"{row['File']}\0{content}", 0, path=True)
        return read_value(content, row)

    def _add(
        self, leak: Leak, file: str, line: int, commit: str, first: str, scan: Literal["history", "files"]
    ) -> None:
        number = self.numbers.setdefault(leak, len(self.numbers) + 1)
        self.rows.append(
            {
                "rule_id": leak[0],
                "file": file,
                "line": line,
                "commit": commit,
                "first_commit": first,
                "value": number,
                "scan": scan,
            }
        )

    def of_history(self, rows: Sequence[dict[str, Any]]) -> None:
        ordered = self.git("rev-list", "--reverse", "--topo-order", self.commit).stdout.split()
        age = {commit: position for position, commit in enumerate(ordered)}
        first: dict[tuple[Leak, str], str] = {}
        for row in sorted(rows, key=lambda row: age[row["Commit"]]):
            commit, file = row["Commit"], row["File"]
            leak = (row["RuleID"], self._value(commit, row))
            self._add(leak, file, row["StartLine"], commit, first.setdefault((leak, file), commit), "history")

    def _oldest_with(self, file: str, value: Value) -> tuple[str, list[int]]:
        """The oldest commit that changed the file and already had the value, and the lines of its copies there."""
        options = ["--topo-order", "--reverse", "--full-history", "-m", "--format=%H"]
        for commit in self.git("log", *options, self.commit, "--", f":(literal){file}").stdout.split():
            content = self.content(commit, file)
            if content is None:
                continue
            same = [0] if value.text == f"{file}\0{content}" else []
            if found := same if value.path else lines_with(content, value.text):
                return commit, found
        raise ScanFailed(FailureReason.VALUE_UNREADABLE)

    def of_files(self, rows: Sequence[dict[str, Any]]) -> None:
        copies: Counter[tuple[Leak, str]] = Counter()
        for row in rows:
            file, value = row["File"], self._value(self.commit, row)
            leak = (row["RuleID"], value)
            commit, found = self._oldest_with(file, value)
            line = found[min(copies[leak, file], len(found) - 1)] - value.lines_down
            copies[leak, file] += 1
            self._add(leak, file, line, commit, commit, "files")


def scan(binary: str, repository: Path, *, run: Run = subprocess.run, exclude: bool = True) -> bytes:
    """`binary` is the gitleaks program, by name or by path. Without `exclude`, no exclusion of the repository
    applies."""
    found = shutil.which(binary)
    if not found:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    program = str(Path(found).resolve())
    source = _git(repository, run)
    commit = source("rev-parse", "--verify", "HEAD^{commit}").stdout.strip()
    if source("rev-parse", "--is-shallow-repository").stdout.strip() != "false":
        raise ScanFailed(FailureReason.SETUP_FAILED)
    with tempfile.TemporaryDirectory() as scratch:
        history, files = Path(scratch, "history"), Path(scratch, "files")
        source("clone", "--quiet", "--bare", "--shared", str(repository), str(history))
        files.mkdir()
        git = _git(history, run)
        count, ignored = _write_files(git, commit, files)
        version = execute([program, "version"], seconds=GIT_SECONDS, cwd=files, run=run).stdout.strip()
        of_history, log = _gitleaks([program, "git", ".", f"--log-opts={commit}"], history, run, exclude)
        of_files, _ = _gitleaks([program, "dir", "."], files, run, exclude)
        commits = _COMMITS.search(log)
        if not commits or not int(commits[1]) or not count:
            raise ScanFailed(FailureReason.EMPTY_SCOPE)
        findings = _Findings(git, commit)
        findings.of_history(of_history)
        findings.of_files(of_files)
    exclusions = read_exclusions(ignored) if exclude else []
    content = {
        "targets": {"commits": int(commits[1]), "files": count},
        "findings": apply_exclusions(findings.rows, exclusions),
        "exclusions": exclusions,
    }
    data = report(Tool.GITLEAKS, version, content)
    # A value can also be in the name of a file or in an exclusion. A short one would match by chance.
    values = [value.text for _, value in findings.numbers if not value.path and len(value.text) >= 16]
    if any(json.dumps(text.encode("latin-1").decode("utf-8", "replace"))[1:-1].encode() in data for text in values):
        raise ScanFailed(FailureReason.TOOL_ERROR)
    return data
