"""gitleaks: the rows of both scans, grouped by rule and value into leaks (design 4.6). A value number only means
something inside its report; the stored finding is known by its commits."""

from collections import Counter, defaultdict
from collections.abc import Iterator

from findings_tracker.domain.evidence import Evidence, GitleaksEvidence
from findings_tracker.domain.identity import Attributes, GitleaksIdentity, Observation
from findings_tracker.domain.report import FailureReason, GitleaksFinding, GitleaksReport, ReportError
from findings_tracker.domain.severity import GITLEAKS_SEVERITY

# Commits of all the leaks of one report together: a value in many files and many commits repeats them in every file,
# and each finding is read and written with its own list. The processing function peaks near 300 of its 512 MB at this
# number, and reaches them at twice it.
MAX_LEAK_COMMITS = 250_000


def read(report: GitleaksReport) -> tuple[tuple[Observation, ...], Evidence]:
    values: defaultdict[tuple[str, int], list[GitleaksFinding]] = defaultdict(list)
    for row in report["findings"]:
        values[(row["rule_id"], row["value"])].append(row)
    observations: list[Observation] = []
    room = MAX_LEAK_COMMITS
    for rows in values.values():
        for observation in _leaks(rows):
            identity = observation.identity
            room -= len(identity.commits) if isinstance(identity, GitleaksIdentity) else 0
            if room < 0:
                raise ReportError(FailureReason.TOO_LARGE, "findings")
            observations.append(observation)
    exclusions = frozenset((e["commit"], e["file"], e["rule_id"], e["line"]) for e in report["exclusions"])
    return tuple(observations), GitleaksEvidence(exclusions)


def _leaks(rows: list[GitleaksFinding]) -> Iterator[Observation]:
    """The findings of one value. When the history has it, they are the ones of the history, in its files (the old
    path after a rename); the scan of the files only adds commits and the line in the oldest one with the value."""
    history = [row for row in rows if row["scan"] == "history"]
    of_the_files = [row for row in rows if row["scan"] == "files"]
    # Grouped once: a value can be in thousands of files.
    by_file: defaultdict[str, list[GitleaksFinding]] = defaultdict(list)
    for row in history or of_the_files:
        by_file[row["file"]].append(row)
    lines: defaultdict[str, list[int]] = defaultdict(list)
    for row in of_the_files:
        lines[row["file"]].append(row["line"])
    files_commits = frozenset(commit for row in of_the_files for commit in (row["commit"], row["first_commit"]))
    for file in sorted(by_file):
        own = by_file[file]
        current = sorted(lines.get(file, []))
        # The history repeats a value once for each commit that adds it; copies inside one commit count one by one.
        copies = max(Counter(row["commit"] for row in own).values()) if history else len(own)
        first_commit = min(row["first_commit"] for row in own)
        commits = files_commits.union(commit for row in own for commit in (row["commit"], row["first_commit"]))
        origin = sorted(row["line"] for row in own if row["commit"] == first_commit or not history)
        origin = origin or sorted(row["line"] for row in own)
        for copy in range(copies):
            origin_line = origin[min(copy, len(origin) - 1)]
            identity = GitleaksIdentity(
                rule=own[0]["rule_id"],
                file=file,
                first_commit=first_commit,
                commits=commits,
                number=copy + 1,
                files_only=not history,
                origin_line=origin_line,
            )
            line = current[min(copy, len(current) - 1)] if current else origin_line
            yield Observation(identity, GITLEAKS_SEVERITY, Attributes(line=line))
