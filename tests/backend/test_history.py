import itertools
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.adapters.tools import gitleaks as gitleaks_tool
from findings_tracker.adapters.tools import read_scan
from findings_tracker.domain import identity
from findings_tracker.domain.history import EventType, Finding, Outcome, Plan, Status, StreamState, plan_scan
from findings_tracker.domain.identity import GitleaksIdentity
from findings_tracker.domain.report import FailureReason, ReportError, ScanOrder, Severity, Tool, parse_report

SAMPLES = Path(__file__).parents[2] / "samples"
START = datetime(2026, 1, 1, tzinfo=UTC)
A, B, C = ("a" * 40, "b" * 40, "c" * 40)


def day(run: int) -> datetime:
    return START + timedelta(days=run)


class Stream:
    """Applies the plans as the table would: findings are replaced by key, events are only added."""

    def __init__(self) -> None:
        self.state = StreamState()
        self.findings: dict[str, Finding] = {}
        self.events: list[tuple[str, EventType, int]] = []
        self._ids = itertools.count(1)
        self._run = 0

    def scan(
        self,
        report: dict[str, Any],
        run: int | None = None,
        allow_empty: frozenset[Tool] = frozenset(),
        answers: dict[str, Severity] | None = None,
    ) -> Plan:
        self._run = run = self._run + 1 if run is None else run
        parsed = parse_report(json.dumps(report).encode(), Tool(report["tool"]))
        plan = plan_scan(
            read_scan(parsed, allow_empty),
            stream=self.state,
            findings=list(self.findings.values()),
            order=ScanOrder(1, run, 1),
            commit=f"{run:040d}",
            at=day(run),
            new_id=lambda: f"id-{next(self._ids)}",
            vulnerability_severities=answers or {},
        )
        for change in plan.changes:
            assert change.previous == self.findings.get(str(change.finding.key))
            self.findings[str(change.finding.key)] = change.finding
            if change.event:
                self.events.append((change.event.finding_id, change.event.type, change.event.order.run_number))
        self.state = plan.stream or self.state
        return plan

    def statuses(self) -> list[str]:
        return sorted(finding.status.value for finding in self.findings.values())

    def one(self, **wanted: object) -> Finding:
        [found] = [f for f in self.findings.values() if all(getattr(f.identity, k) == v for k, v in wanted.items())]
        return found


def checkov(*rows: tuple[str, int], **changes: Any) -> dict[str, Any]:
    """A Checkov report with one row for each (resource, line) in `t/a.yaml`."""
    return {
        "schema_version": 1,
        "tool": "checkov",
        "tool_version": "1",
        "result": "ok",
        "targets": [{"path": "t", "files": ["t/a.yaml"], "results": 5}],
        "rules_run": ["SC-1"],
        "findings": [
            {
                "check_id": "SC-1",
                "check_name": "rule",
                "file_path": "t/a.yaml",
                "resource": resource,
                "status": "FAILED",
                "line": line,
            }
            for resource, line in rows
        ],
        "severities": [{"check_id": "SC-1", "severity": "high"}],
        "not_evaluated": [],
        "not_scanned": [],
    } | changes


def pip(*rows: tuple[str, list[str]], **changes: Any) -> dict[str, Any]:
    """A pip-audit report with one row for each (identifier, aliases) of one package."""
    return {
        "schema_version": 1,
        "tool": "pip-audit",
        "tool_version": "1",
        "result": "ok",
        "targets": [{"path": "requirements.txt", "packages": 3}],
        "findings": [
            {
                "file": "requirements.txt",
                "name": "some-package",
                "version": "1.0",
                "id": identifier,
                "aliases": aliases,
                "fix_versions": [],
            }
            for identifier, aliases in rows
        ],
        "not_evaluated": [],
        "not_scanned": [],
    } | changes


def leak(
    value: int, commit: str, line: int = 1, *, first: str = "", scan: str = "history", file: str = "k.pem"
) -> dict[str, Any]:
    return {
        "rule_id": "private-key",
        "file": file,
        "line": line,
        "commit": commit,
        "first_commit": first or commit,
        "value": value,
        "scan": scan,
    }


def gitleaks(*rows: dict[str, Any], exclusions: tuple[tuple[str, int], ...] = ()) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "tool": "gitleaks",
        "tool_version": "1",
        "result": "ok",
        "targets": {"commits": 3, "files": 2},
        "findings": list(rows),
        "exclusions": [
            {"commit": commit, "file": "k.pem", "rule_id": "private-key", "line": line} for commit, line in exclusions
        ],
    }


# Every row of the table of design 4.2, with the three tools (C1).
@pytest.mark.parametrize(("tool", "gone"), [("checkov", 1), ("pip-audit", 1), ("gitleaks", 1)])
def test_samples_go_through_every_transition(tool: str, gone: int) -> None:
    def sample(name: str) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((SAMPLES / tool / f"{name}.json").read_text())
        return loaded

    stream = Stream()
    opened = stream.scan(sample("appeared"))
    total = len(opened.changes)
    assert [c.event.type for c in opened.changes if c.event] == [EventType.OPENED] * total
    assert stream.statuses() == ["open"] * total

    moved = stream.scan(sample("kept"))
    assert [c.event for c in moved.changes if c.event] == []
    assert stream.statuses() == ["open"] * total

    solved = stream.scan(sample("solved"))
    [change] = [c for c in solved.changes if c.event]
    assert change.event is not None and change.event.type is EventType.SOLVED
    assert (change.finding.solved_at, change.finding.solved_commit) == (day(3), f"{3:040d}")
    assert change.finding.last_seen == day(2)
    assert stream.scan(sample("solved")).changes == ()

    reopened = stream.scan(sample("reopened"))
    [again] = [c for c in reopened.changes if c.event]
    assert again.finding.finding_id == change.finding.finding_id
    assert again.finding.status is Status.REOPENED
    assert (again.finding.opened_at, again.finding.opened_commit) == (day(1), f"{1:040d}")
    assert (again.finding.open_since, again.finding.solved_at, again.finding.last_seen) == (day(5), None, None)

    before = dict(stream.findings)
    failed = stream.scan(sample("failed"))
    assert (failed.outcome, failed.changes) == (Outcome.FAILED, ())
    assert stream.findings == before
    assert stream.state == StreamState(ScanOrder(1, 6, 1), day(5))
    assert [kind for _, kind, _ in stream.events].count(EventType.SOLVED) == gone
    assert len(stream.events) == total + 2


def test_the_count_of_a_scan_is_of_the_findings_of_the_history_that_it_has() -> None:
    """One row that joins two open findings has both of them: each stays in the history."""
    stream = Stream()
    row = {"file": "requirements.txt", "name": "sample", "version": "1", "aliases": [], "fix_versions": []}
    report = json.loads((SAMPLES / "pip-audit/appeared.json").read_bytes())
    stream.scan(report | {"findings": [row | {"id": "PYSEC-0000-0001"}, row | {"id": "PYSEC-0000-0002"}]})

    plan = stream.scan(report | {"findings": [row | {"id": "PYSEC-0000-0001", "aliases": ["PYSEC-0000-0002"]}]})

    assert plan.scan is not None
    assert (plan.scan.findings_count, stream.statuses()) == (2, ["open", "open"])
    # Late, the same report is compared with nothing: its one row is one finding.
    late = stream.scan(report | {"findings": [row | {"id": "PYSEC-0000-0001", "aliases": ["PYSEC-0000-0002"]}]}, run=1)
    assert late.scan is not None
    assert (late.outcome, late.scan.findings_count) == (Outcome.LATE, 1)


@pytest.mark.parametrize(("run", "outcome"), [(5, Outcome.REPEATED), (4, Outcome.LATE)])
def test_repeated_and_late_scans_change_no_finding(run: int, outcome: Outcome) -> None:
    stream = Stream()
    stream.scan(checkov(("R", 1)), run=5)
    plan = stream.scan(checkov(), run=run)
    assert (plan.outcome, plan.changes, plan.stream) == (outcome, (), None)
    assert (plan.scan is None) is (outcome is Outcome.REPEATED)
    assert plan.open_by_severity == {Severity.HIGH: 1}


def test_a_failed_scan_moves_the_order_so_an_older_one_is_late() -> None:
    stream = Stream()
    stream.scan(checkov(("R", 1)), run=1)
    stream.scan({"schema_version": 1, "tool": "checkov", "result": "failed", "reason": "timeout"}, run=3)
    assert stream.scan(checkov(), run=2).outcome is Outcome.LATE
    assert stream.statuses() == ["open"]


# A finding does not close without evidence (C4).
NO_EVIDENCE: list[tuple[Callable[..., dict[str, Any]], dict[str, Any], Tool | None]] = [
    (checkov, {"not_evaluated": [{"check_id": "SC-1", "file_path": "t/a.yaml", "resource": "R"}]}, None),
    (checkov, {"rules_run": ["SC-2"]}, None),
    (checkov, {"targets": [{"path": "u", "files": ["u/b.yaml"], "results": 5}], "not_scanned": ["t/a.yaml"]}, None),
    (checkov, {"targets": [{"path": "t", "files": ["t/a.yaml"], "results": 0}]}, Tool.CHECKOV),
    (pip, {"not_evaluated": [{"file": "requirements.txt", "name": "some-package"}]}, None),
    (pip, {"targets": [{"path": "requirements.txt", "packages": 0}]}, Tool.PIP_AUDIT),
    (pip, {"targets": [{"path": "x.lock", "packages": 2}], "not_scanned": ["requirements.txt"]}, None),
]


@pytest.mark.parametrize(("report", "changes", "allow"), NO_EVIDENCE)
def test_an_absent_finding_without_evidence_stays_open(
    report: Callable[..., dict[str, Any]], changes: dict[str, Any], allow: Tool | None
) -> None:
    present = ("R", 1) if report is checkov else ("GHSA-a", [])
    allowed = frozenset({allow}) if allow else frozenset()
    stream = Stream()
    stream.scan(report(present))
    first = stream.scan(report(**changes), allow_empty=allowed)
    assert first.outcome is Outcome.PROCESSED
    [kept] = stream.findings.values()
    assert (kept.status, kept.last_seen, kept.open_since) == (Status.OPEN, day(1), day(1))
    assert stream.scan(report(**changes), allow_empty=allowed).changes == ()
    assert [kind for _, kind, _ in stream.events] == [EventType.OPENED, EventType.NOT_EVALUATED]

    # Evaluated again: the stored date is cleared, without an event.
    stream.scan(report(present))
    [seen] = stream.findings.values()
    assert seen.last_seen is None
    assert len(stream.events) == 2


@pytest.mark.parametrize(
    "report",
    [
        checkov(targets=[]),
        checkov(targets=[{"path": "t", "files": [], "results": 5}]),
        checkov(targets=[{"path": "t", "files": ["t/a.yaml"], "results": 0}]),
        pip(targets=[]),
        pip(targets=[{"path": "requirements.txt", "packages": 0}]),
        gitleaks() | {"targets": {"commits": 0, "files": 2}},
    ],
)
def test_an_empty_scope_is_a_failed_scan(report: dict[str, Any]) -> None:
    plan = Stream().scan(report)
    assert plan.scan is not None
    assert (plan.outcome, plan.scan.reason) == (Outcome.FAILED, FailureReason.EMPTY_SCOPE)


@pytest.mark.parametrize(
    ("report", "allow"),
    [
        (checkov(), None),
        (checkov(targets=[{"path": "u", "files": ["u/b.yaml"], "results": 5}]), None),
        (pip(), None),
        (pip(targets=[{"path": "other.txt", "packages": 2}]), None),
        (pip(targets=[]), Tool.PIP_AUDIT),
    ],
    ids=["corrected", "deleted file", "upgraded", "deleted requirements", "deleted, empty allowed"],
)
def test_a_corrected_finding_and_a_deleted_file_do_close(report: dict[str, Any], allow: Tool | None) -> None:
    stream = Stream()
    stream.scan(checkov(("R", 1)) if report["tool"] == "checkov" else pip(("GHSA-a", [])))
    stream.scan(report, allow_empty=frozenset({allow}) if allow else frozenset())
    assert stream.statuses() == ["solved"]


def test_of_two_equal_findings_the_highest_number_closes() -> None:
    stream = Stream()
    stream.scan(checkov(("R", 30), ("R", 10)))
    stream.scan(checkov(("R", 33)))
    assert (stream.one(number=1).status, stream.one(number=1).attributes.line) == (Status.OPEN, 33)
    assert stream.one(number=2).status is Status.SOLVED


def test_any_alias_is_the_same_vulnerability_and_identifiers_accumulate() -> None:
    stream = Stream()
    stream.scan(pip(("PYSEC-1", ["GHSA-a"])), answers={})
    stream.scan(pip(("CVE-1", ["GHSA-a"])), answers={"CVE-1": Severity.LOW})
    stream.scan(pip(("CVE-1", [])))
    [finding] = stream.findings.values()
    assert finding.identity.identifiers == {"PYSEC-1", "GHSA-a", "CVE-1"}  # type: ignore[union-attr]
    # Without a new answer the severity stays; a new one replaces it, also while the finding is not evaluated.
    assert finding.severity is Severity.LOW
    skipped = pip(not_evaluated=[{"file": "requirements.txt", "name": "some-package"}])
    stream.scan(skipped, answers={"CVE-1": Severity.HIGH})
    plan = stream.scan(skipped, answers={"CVE-1": Severity.MEDIUM})
    assert plan.open_by_severity == {Severity.MEDIUM: 1}


def test_vulnerabilities_joined_by_the_database_stay_open_together() -> None:
    stream = Stream()
    stream.scan(pip(("PYSEC-1", []), ("GHSA-a", [])))
    assert stream.scan(pip(("PYSEC-1", ["GHSA-a"]))).open_by_severity == {None: 2}
    stream.scan(pip())
    stream.scan(pip(("GHSA-a", ["PYSEC-1"])))
    assert stream.statuses() == ["reopened", "solved"]


# gitleaks (C3, design 4.6).
def test_of_two_solved_findings_of_one_vulnerability_the_oldest_reopens() -> None:
    stream = Stream()

    def report(*found: tuple[str, ...]) -> dict[str, Any]:
        row = {"file": "requirements.txt", "name": "pkg", "version": "1", "fix_versions": []}
        rows = [row | {"id": ids[0], "aliases": list(ids[1:])} for ids in found]
        targets = [{"path": "requirements.txt", "packages": 1}]
        common = {"schema_version": 1, "tool": "pip-audit", "tool_version": "1", "result": "ok"}
        return common | {"targets": targets, "findings": rows, "not_evaluated": [], "not_scanned": []}

    stream.scan(report(("X",)))
    stream.scan(report(("X",), ("Y",)))
    stream.scan(report())
    stream.scan(report(("Y", "X")))

    assert [(f.status, f.opened_at) for f in stream.findings.values() if f.is_open] == [(Status.REOPENED, day(1))]


def test_a_moved_secret_is_one_finding_and_two_secrets_are_two() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 1), leak(2, A, 2)))
    stream.scan(gitleaks(leak(7, A, 1), leak(7, B, 9, first=A), leak(8, A, 2)))
    assert stream.statuses() == ["open", "open"]


def test_a_leak_that_leaves_does_not_hide_the_one_that_enters() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A)))
    stream.scan(gitleaks(leak(1, B), exclusions=((A, 1),)))
    assert stream.one(first_commit=A).status is Status.SOLVED
    assert stream.one(first_commit=B).status is Status.OPEN


def test_a_key_replaced_in_place_opens_and_stays_when_the_first_is_excluded() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A), leak(1, A, scan="files")))
    stream.scan(gitleaks(leak(1, A), leak(2, B, scan="files")))
    assert stream.statuses() == ["open", "open"]
    stream.scan(gitleaks(leak(1, B, scan="files"), exclusions=((A, 1),)))
    assert stream.one(first_commit=A).status is Status.SOLVED
    assert stream.one(first_commit=B).status is Status.OPEN


def test_a_key_only_of_the_files_closes_only_with_its_exclusion() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, B, 4, scan="files")))
    stream.scan(gitleaks())
    assert stream.statuses() == ["open"]
    # Another line, another commit: not its exclusion.
    stream.scan(gitleaks(exclusions=((B, 5), (A, 4))))
    assert stream.statuses() == ["open"]
    stream.scan(gitleaks(exclusions=((B, 4),)))
    assert stream.statuses() == ["solved"]
    stream.scan(gitleaks(exclusions=((B, 4),)))
    assert stream.statuses() == ["solved"]


def test_a_key_that_the_history_sees_later_does_not_open_twice() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, B, scan="files")))
    stream.scan(gitleaks(leak(1, C), leak(1, B, first=C, scan="files")))
    [finding] = stream.findings.values()
    assert (finding.status, finding.identity.files_only) == (Status.OPEN, False)  # type: ignore[union-attr]
    # From now on it is a leak of the history: absent means gone.
    stream.scan(gitleaks())
    assert stream.statuses() == ["solved"]


def test_a_new_leak_only_of_the_files_is_never_one_of_the_history() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A), leak(1, B, first=A)))
    stream.scan(gitleaks(leak(2, B, scan="files"), exclusions=((A, 1),)))
    assert stream.statuses() == ["open", "solved"]


def test_a_leak_of_the_history_does_not_take_the_place_of_one_only_of_the_files() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, B, scan="files"), leak(2, B, 30)))
    stream.scan(gitleaks(leak(2, B, 30)))
    assert stream.statuses() == ["open", "open"]
    assert stream.one(files_only=False).attributes.line == 30


def test_a_renamed_file_keeps_one_finding_with_the_old_path() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A), leak(1, A, scan="files")))
    stream.scan(gitleaks(leak(1, A), leak(1, A, 5, scan="files", file="new.pem")))
    [finding] = stream.findings.values()
    assert isinstance(finding.identity, GitleaksIdentity)
    assert (finding.identity.file, finding.status) == ("k.pem", Status.OPEN)


def test_values_of_one_commit_are_told_apart_by_their_other_commits() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 1), leak(2, A, 2), leak(2, B, 2, first=A)))
    both = stream.one(commits=frozenset({A, B}))
    stream.scan(gitleaks(leak(1, A, 2), leak(1, B, 2, first=A), exclusions=((A, 1),)))
    assert stream.findings[str(both.key)].status is Status.OPEN
    assert stream.statuses() == ["open", "solved"]


def test_copies_of_one_value_in_one_commit_count_one_by_one() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 1), leak(1, A, 8)))
    stream.scan(gitleaks(leak(1, A, 1), leak(1, A, 8), leak(1, B, 9, first=A)))
    assert stream.statuses() == ["open", "open"]
    # A third value of the same commit takes a free number.
    stream.scan(gitleaks(leak(1, A, 1), leak(1, A, 8), leak(2, A, 20)))
    assert stream.statuses() == ["open", "open", "open"]


def by_line(stream: Stream) -> dict[int, tuple[Status, datetime]]:
    """The state and first date of each leak, by its line in its first commit."""
    return {f.identity.origin_line: (f.status, f.opened_at) for f in stream.findings.values()}  # type: ignore[union-attr]


# Without the exclusion it is a rewritten history: the line of the value that is still there decides.
@pytest.mark.parametrize("noted", [True, False], ids=["excluded", "no-exclusion"])
@pytest.mark.parametrize(("gone", "stays"), [(5, 9), (9, 5)])
def test_of_two_secrets_of_one_commit_the_excluded_line_closes(gone: int, stays: int, noted: bool) -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 5), leak(2, A, 9)))
    exclusions = ((A, gone),) if noted else ()

    # The one that stays was also moved by a later commit.
    stream.scan(gitleaks(leak(1, A, stays), leak(1, B, 2, first=A), exclusions=exclusions))

    assert by_line(stream) == {stays: (Status.OPEN, day(1)), gone: (Status.SOLVED, day(1))}


def test_an_excluded_secret_that_returns_is_the_same_finding() -> None:
    stream = Stream()
    both = gitleaks(leak(1, A, 5), leak(2, A, 9))
    stream.scan(both)
    ids = {f.identity.origin_line: f.finding_id for f in stream.findings.values()}  # type: ignore[union-attr]
    stream.scan(gitleaks(leak(1, A, 9), exclusions=((A, 5),)))

    stream.scan(both)

    assert by_line(stream) == {5: (Status.REOPENED, day(1)), 9: (Status.OPEN, day(1))}
    assert {f.identity.origin_line: f.finding_id for f in stream.findings.values()} == ids  # type: ignore[union-attr]
    assert [(kind, run) for found, kind, run in stream.events if found == ids[9]] == [(EventType.OPENED, 1)]


def test_of_three_secrets_of_one_commit_only_the_excluded_one_closes() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 5), leak(2, A, 9), leak(3, A, 12)))

    stream.scan(gitleaks(leak(1, A, 5), leak(2, A, 12), exclusions=((A, 9),)))

    assert {line: status for line, (status, _) in by_line(stream).items()} == {
        5: Status.OPEN,
        9: Status.SOLVED,
        12: Status.OPEN,
    }


def test_two_secrets_in_one_line_close_the_highest_number() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 5), leak(2, A, 5)))

    stream.scan(gitleaks(leak(1, A, 5), exclusions=((A, 5),)))

    assert sorted((f.identity.number, f.status) for f in stream.findings.values()) == [  # type: ignore[union-attr]
        (1, Status.OPEN),
        (2, Status.SOLVED),
    ]


def test_an_exclusion_that_arrives_with_a_new_leak() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 5), leak(2, A, 9)))

    stream.scan(gitleaks(leak(1, A, 9), leak(2, B, 5), exclusions=((A, 5),)))

    assert stream.statuses() == ["open", "open", "solved"]
    assert stream.one(first_commit=A, origin_line=5).status is Status.SOLVED
    assert stream.one(first_commit=B).status is Status.OPEN


def test_a_key_only_of_the_files_that_takes_an_excluded_line_keeps_its_finding() -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, A, 5, scan="files"), leak(2, A, 9, scan="files")))
    stream.scan(gitleaks(leak(2, A, 9, scan="files"), exclusions=((A, 5),)))

    stream.scan(gitleaks(leak(2, A, 5, scan="files"), exclusions=((A, 5),)))

    # The revoked one stays closed, and no second finding holds the value that moved.
    assert by_line(stream) == {5: (Status.SOLVED, day(1)), 9: (Status.OPEN, day(1))}
    assert [kind for _, kind, run in stream.events if run == 3] == []


def test_a_plan_applied_in_part_is_completed_by_calculating_it_again() -> None:
    stream = Stream()
    stream.scan(checkov(("R", 1), ("S", 2)))
    report = parse_report(json.dumps(checkov(("T", 3), ("U", 4))).encode(), Tool.CHECKOV)

    def plan() -> Plan:
        return plan_scan(
            read_scan(report, frozenset()),
            stream=stream.state,
            findings=list(stream.findings.values()),
            order=ScanOrder(1, 2, 1),
            commit=B,
            at=day(2),
            new_id=lambda: "new",
        )

    whole = plan().changes
    stream.findings |= {str(change.finding.key): change.finding for change in whole[::2]}
    assert [c.finding.key for c in plan().changes] == [c.finding.key for c in whole[1::2]]


@pytest.mark.parametrize("limit", ["MAX_COMPARISONS", "MAX_SHARED_COMMITS"])
def test_more_to_compare_than_a_limit_is_a_failed_scan_that_changes_nothing(
    limit: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    stream = Stream()
    stream.scan(gitleaks(leak(1, "1" * 40)))
    before = dict(stream.findings)
    monkeypatch.setattr(identity, limit, 0)

    plan = stream.scan(gitleaks(leak(1, "2" * 40, first="1" * 40)))

    assert plan.scan and (plan.outcome, plan.scan.reason) == (Outcome.FAILED, FailureReason.TOO_LARGE)
    assert stream.findings == before


def test_many_leaks_of_one_file_whose_lines_were_rewritten_many_times_are_processed() -> None:
    added = {value: f"{value:040x}" for value in range(1, 151)}
    rewrites = [f"{n:040x}" for n in range(1001, 1047)]

    def report(count: int) -> dict[str, Any]:
        """Each value in the commit that added it and in each of the first `count` that rewrote its line."""
        return gitleaks(
            *(leak(v, commit, v, first=first) for v, first in added.items() for commit in [first, *rewrites[:count]])
        )

    stream = Stream()
    stream.scan(report(45))

    plan = stream.scan(report(46))

    assert plan.outcome is Outcome.PROCESSED
    assert stream.statuses() == ["open"] * 150
    assert [change.event for change in plan.changes if change.event] == []


def test_more_commits_of_leaks_than_the_limit_are_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gitleaks_tool, "MAX_LEAK_COMMITS", 1)

    with pytest.raises(ReportError) as caught:
        Stream().scan(gitleaks(leak(1, "1" * 40), leak(1, "2" * 40)))

    assert caught.value.reason is FailureReason.TOO_LARGE
