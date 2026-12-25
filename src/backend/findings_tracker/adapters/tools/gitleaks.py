"""gitleaks: the rows of both scans, grouped by rule and value into leaks (design 4.6). A value number only means
something inside its report; the stored finding is known by its commits."""

from collections import Counter, defaultdict
from collections.abc import Iterator

from findings_tracker.domain.evidence import Evidence, GitleaksEvidence
from findings_tracker.domain.identity import Attributes, GitleaksIdentity, Observation
from findings_tracker.domain.report import GitleaksFinding, GitleaksReport
from findings_tracker.domain.severity import GITLEAKS_SEVERITY


def read(report: GitleaksReport) -> tuple[tuple[Observation, ...], Evidence]:
    values: defaultdict[tuple[str, int], list[GitleaksFinding]] = defaultdict(list)
    for row in report["findings"]:
        values[(row["rule_id"], row["value"])].append(row)
    observations = tuple(observation for rows in values.values() for observation in _leaks(rows))
    exclusions = frozenset((e["commit"], e["file"], e["rule_id"], e["line"]) for e in report["exclusions"])
    return observations, GitleaksEvidence(exclusions)


def _leaks(rows: list[GitleaksFinding]) -> Iterator[Observation]:
    """The findings of one value. When the history has it, they are the ones of the history, in its files (the old
    path after a rename); the scan of the files only adds commits and the line in the oldest one with the value."""
    history = [row for row in rows if row["scan"] == "history"]
    of_the_files = [row for row in rows if row["scan"] == "files"]
    for file in sorted({row["file"] for row in history or of_the_files}):
        own = [row for row in history or of_the_files if row["file"] == file]
        current = sorted(row["line"] for row in of_the_files if row["file"] == file)
        # The history repeats a value once for each commit that adds it; copies inside one commit count one by one.
        copies = max(Counter(row["commit"] for row in own).values()) if history else len(own)
        first_commit = min(row["first_commit"] for row in own)
        commits = frozenset(commit for row in own + of_the_files for commit in (row["commit"], row["first_commit"]))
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
