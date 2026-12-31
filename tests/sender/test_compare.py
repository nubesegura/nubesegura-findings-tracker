"""What stops a pipeline (design 3.3): only an exception in force that names the finding takes it out."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sender import compare

from findings_tracker.domain import registration
from findings_tracker.domain.coverage import Result, match_of

REPOSITORY = 1516158196
NOW = datetime(2030, 1, 21, 12, tzinfo=UTC)
COMMIT = "a" * 40
SOFTWARE = {"package": "samplelib", "identifiers": ["SAMPLE-2030-0001"]}


def pip_audit_report(not_scanned: tuple[str, ...] = ()) -> dict[str, Any]:
    row = {"file": "requirements.txt", "name": "samplelib", "version": "1.0", "id": "SAMPLE-2030-0001"}
    return {
        "schema_version": 1,
        "tool": "pip-audit",
        "tool_version": "2.0",
        "result": "ok",
        "targets": [{"path": "requirements.txt", "packages": 1}],
        "findings": [row | {"aliases": ["OTHER-1"], "fix_versions": []}],
        "not_evaluated": [{"file": "requirements.txt", "name": "windows-only"}],
        "not_scanned": list(not_scanned),
    }


def gitleaks_report(*lines: int, file: str = "src/sample.txt") -> dict[str, Any]:
    row = {"rule_id": "generic-api-key", "file": file, "commit": COMMIT, "first_commit": COMMIT, "scan": "history"}
    return {
        "schema_version": 1,
        "tool": "gitleaks",
        "tool_version": "8",
        "result": "ok",
        "targets": {"commits": 1, "files": 1},
        "findings": [row | {"line": line, "value": number} for number, line in enumerate(lines, 1)],
        "exclusions": [],
    }


def checkov_report() -> dict[str, Any]:
    row = {"check_id": "SC-1", "check_name": "n", "file_path": "templates/a.yaml", "resource": "R.a"}
    return {
        "schema_version": 1,
        "tool": "checkov",
        "tool_version": "3",
        "result": "ok",
        "targets": [{"path": "templates", "files": ["templates/a.yaml"], "results": 1}],
        "rules_run": ["SC-1"],
        "findings": [row | {"status": "FAILED", "line": 1}],
        "severities": [],
        "not_evaluated": [],
        "not_scanned": ["other.yaml"],
    }


def answer(of: str, *entries: object, **changed: object) -> bytes:
    content = {"version": 1, "generated_at": NOW.isoformat(), "repository_id": REPOSITORY, "tool": of}
    return json.dumps(content | {"entries": list(entries)} | changed).encode()


def entry(match: object, result: str = "accepted", until: str | None = "2030-01-21") -> dict[str, object]:
    return {"result": result, "until": until, "match": match}


def run(
    report: dict[str, Any], given: bytes | None, capsys: pytest.CaptureFixture[str], branch: str = "main"
) -> tuple[int, list[dict[str, Any]], str]:
    environ = {"GITHUB_REPOSITORY_ID": str(REPOSITORY)}
    code = compare.run(json.dumps(report).encode(), compare.read_answer, given, branch, environ, NOW)
    output = capsys.readouterr().out
    return code, [json.loads(line) for line in output.splitlines() if line.startswith("{")], output


@pytest.mark.parametrize(
    ("report", "match", "result"),
    [
        (pip_audit_report(), {"package": "samplelib", "identifiers": ["OTHER-1"]}, "accepted"),
        (checkov_report(), {"rule": "SC-1", "branch": "main", "resource": None}, "accepted"),
        (gitleaks_report(12), {"rule": "generic-api-key", "file": "src/sample.txt", "commit": COMMIT,
                               "line": 12, "count": 1}, "revoked"),
    ],
)  # fmt: skip
def test_the_exit_of_each_tool(
    report: dict[str, Any], match: dict[str, object], result: str, capsys: pytest.CaptureFixture[str]
) -> None:
    tool = report["tool"]
    until = "2030-01-21" if result == "accepted" else None
    code, lines, output = run(report, answer(tool, entry(match, result, until)), capsys)
    assert (code, lines[0]["result"], lines[0]["until"]) == (0, result, until)
    assert lines[-1] | {"not_evaluated": 0, "not_scanned": 0} == {
        "version": 1, "tool": tool, "scan": "ok", "exceptions": "used", "open": 0,
        "accepted": int(result == "accepted"), "false_positive": 0, "revoked": int(result == "revoked"),
        "not_evaluated": 0, "not_scanned": 0,
    }  # fmt: skip
    assert "::error::" not in output

    code, lines, output = run(report, answer(tool), capsys)
    assert (code, lines[0]["result"], lines[-1]["open"]) == (1, "open", 1)
    assert "::error::1 findings are not accepted." in output

    failed = {"schema_version": 1, "tool": tool, "result": "failed", "reason": "timeout"}
    code, lines, _ = run(failed, answer(tool, entry(match, result, until)), capsys)
    assert (code, lines[-1]["scan"]) == (2, "failed")


@pytest.mark.parametrize(
    ("report", "said"),
    [
        (pip_audit_report(("a%0A##[b]/requirements.txt",)), "not audited: a%250A#\\u0023[b]/requirements.txt."),
        (pip_audit_report() | {"targets": [], "findings": []}, "nothing to look at (empty_scope)."),
        ({"schema_version": 1, "tool": "pip-audit", "result": "failed", "reason": "timeout"}, "failed (timeout)."),
        ({"tool": "pip-audit"}, "failed (bad_schema)."),
    ],
)
def test_an_incomplete_scan_says_why(report: dict[str, Any], said: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, output = run(report, answer("pip-audit"), capsys)
    errors = [line for line in output.splitlines() if line.startswith("::error::The scan is not complete")]
    assert code == 2 and len(errors) == 1 and errors[0].endswith(said)


def test_the_packages_that_were_not_evaluated_are_named(capsys: pytest.CaptureFixture[str]) -> None:
    _, _, output = run(pip_audit_report(), answer("pip-audit", entry(SOFTWARE)), capsys)
    assert "::warning::Packages not evaluated, so not audited: windows-only (requirements.txt)." in output


def test_an_incomplete_scan_is_never_a_pass(capsys: pytest.CaptureFixture[str]) -> None:
    covered = answer("pip-audit", entry(SOFTWARE))
    code, lines, _ = run(pip_audit_report(("other/requirements.txt",)), covered, capsys)
    assert (code, lines[0]["result"], lines[-1]["scan"]) == (2, "accepted", "partial")
    assert (lines[-1]["not_scanned"], lines[-1]["not_evaluated"]) == (1, 1)
    for empty in (pip_audit_report() | {"targets": [], "findings": []}, {"tool": "pip-audit"}):
        code, lines, _ = run(empty, covered, capsys)
        assert (code, lines[-1]["scan"]) == (2, "failed")


@pytest.mark.parametrize(
    ("given", "word"),
    [
        (None, "no_answer"),
        (b"not json", "no_answer"),
        (b'{"exceptions":"refused"}', "refused"),
        (b'{"exceptions":"used"}', "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), repository_id=1), "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), tool="checkov"), "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), version=2), "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), version=True), "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), generated_at="2030-01-21T12:00:00"), "no_answer"),
        (answer("pip-audit", entry(SOFTWARE), generated_at=(NOW - timedelta(hours=3)).isoformat()), "old_answer"),
        (answer("pip-audit", entry(SOFTWARE), generated_at=(NOW + timedelta(hours=1)).isoformat()), "old_answer"),
        (answer("pip-audit", entry(SOFTWARE, until="2030-01-20")), "used"),
        (answer("pip-audit", entry(SOFTWARE, until=None)), "used"),
        (answer("pip-audit", entry(SOFTWARE, until="20300301")), "used"),
        (answer("pip-audit", entry(SOFTWARE, result="ignored")), "used"),
        (answer("pip-audit", entry(SOFTWARE | {"extra": 1})), "used"),
        (answer("pip-audit", entry({"package": "samplelib"}), None, "x", entry([1])), "used"),
    ],
)
def test_an_answer_that_cannot_be_trusted_covers_nothing(
    given: bytes | None, word: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines, output = run(pip_audit_report(), given, capsys)
    assert (code, lines[0]["result"], lines[-1]["exceptions"]) == (1, "open", word)
    assert ("The exceptions could not be read" in output) == (word != "used")


@pytest.mark.parametrize(
    "report", [pip_audit_report(), checkov_report(), gitleaks_report(12, 12)], ids=lambda report: report["tool"]
)
def test_the_printed_finding_names_it_as_a_mark(report: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    _, lines, _ = run(report, None, capsys)
    finding = lines[0]["finding"]
    body = {"mark": "false_positive", "finding": finding, "confirmed_not_real": True, "reason": "A sample value."}
    assert registration.mark(body).scanned
    assert (finding["version"], finding["repository_id"], finding["tool"]) == (1, REPOSITORY, report["tool"])
    match = {name: value for name, value in finding.items() if name not in ("version", "repository_id", "tool")}
    match.pop("versions", None)
    marked = entry(match, "false_positive", None)
    code, after, _ = run(report, answer(report["tool"], marked), capsys)
    assert code == 0 and after[-1]["false_positive"] == len(lines) - 1
    assert match_of(Result.FALSE_POSITIVE, match)


def test_a_second_secret_of_a_marked_line_stays_open(capsys: pytest.CaptureFixture[str]) -> None:
    mark = {"rule": "generic-api-key", "file": "src/sample.txt", "commit": COMMIT, "line": 12, "count": 1}
    code, lines, _ = run(gitleaks_report(12, 12), answer("gitleaks", entry(mark, "false_positive", None)), capsys)
    assert (code, lines[-1]["open"]) == (1, 2)


def test_a_file_name_cannot_write_a_workflow_command(capsys: pytest.CaptureFixture[str]) -> None:
    _, lines, output = run(gitleaks_report(1, file="a ##[add-mask]b ::error::c"), None, capsys)
    assert lines[0]["finding"]["file"] == "a ##[add-mask]b ::error::c"
    assert "##[" not in output
    assert all(line.startswith(("{", "::warning::The exceptions", "::error::1 ")) for line in output.splitlines())


def test_the_program_reads_its_two_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "report.json").write_text(json.dumps(pip_audit_report()))
    arguments = ["--report", str(tmp_path / "report.json"), "--branch", "main"]
    environ = {"GITHUB_REPOSITORY_ID": str(REPOSITORY)}
    assert compare.main(arguments, environ) == 1
    assert compare.main([*arguments, "--answer", str(tmp_path / "missing.json")], environ) == 1
    assert compare.main(arguments, {}) == 2
    assert compare.main(["--report", str(tmp_path / "missing.json"), "--branch", "main"], environ) == 2
    capsys.readouterr()
