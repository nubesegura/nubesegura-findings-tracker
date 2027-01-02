"""The sending step from end to end: a failed scan is sent as such, and nothing makes the workflow fail."""

import gzip
import json
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sender import main, send

from findings_tracker.domain.report import Tool

ROOT = Path(__file__).resolve().parents[2]


def step(argv: list[str], capsys: pytest.CaptureFixture[str], **environ: str) -> tuple[list[bytes], str]:
    posted: list[bytes] = []

    def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        if method == "GET":
            return 200, b'{"value": "fake-token"}'
        posted.append(gzip.decompress(body or b""))
        return 202, b""

    defaults = {
        send.URL_VARIABLE: "https://reception.example/reports",
        send.TOKEN_URL_VARIABLE: "https://token.example/id?v=2",
        send.TOKEN_REQUEST_VARIABLE: "fake-request",
    }
    assert main.main(argv, send.Runtime(defaults | environ, transport)) == 0
    output = "".join(capsys.readouterr())
    assert "reception.example" not in output
    return posted, output


@pytest.mark.parametrize(
    ("tool", "reason"),
    [("pip-audit", "setup_failed"), ("checkov", "setup_failed")],
)
def test_a_scan_that_cannot_run_is_sent_as_failed(
    tool: str, reason: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Neither a git repository nor the rules.
    posted, output = step([tool, "--repository", str(tmp_path), "--rules", str(tmp_path)], capsys)
    assert json.loads(posted[0]) == {"schema_version": 1, "tool": tool, "result": "failed", "reason": reason}
    assert f"::warning::The {tool} scan failed ({reason})." in output
    assert str(tmp_path) not in output


def test_the_report_of_a_repository_is_sent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607 - a fixed command
    # No requirement file: the portal decides that the scope is empty, and the tool only says its version.
    tool = tmp_path / "fake-python"
    tool.write_text("#!/bin/sh\necho pip-audit 2.0.0\n")
    tool.chmod(0o755)
    posted, output = step(["pip-audit", "--repository", str(tmp_path), "--python", str(tool)], capsys)
    assert json.loads(posted[0])["targets"] == []
    assert output == "The pip-audit report was received.\n"


@pytest.mark.parametrize("argv", [[], ["trivy"], ["pip-audit", "--unknown"]])
def test_wrong_arguments_are_one_warning(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert step(argv, capsys) == ([], "::warning::The findings report was not sent.\n")


@pytest.mark.parametrize(("images", "sent"), [("--images=none", []), ("--images=", "tool_error")])
def test_only_the_exact_none_sends_an_empty_list_of_images(
    images: str, sent: object, capsys: pytest.CaptureFixture[str]
) -> None:
    posted, _ = step(["ecr", images], capsys)
    report = json.loads(posted[0])
    assert report.get("reason", report.get("images")) == sent


@pytest.mark.parametrize("missing", [send.URL_VARIABLE, send.TOKEN_URL_VARIABLE, send.TOKEN_REQUEST_VARIABLE])
def test_images_that_cannot_be_sent_are_one_warning_before_entering_aws(
    missing: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sender.main.ecr.scan", lambda *_: pytest.fail("the scan of the day would be spent"))
    output = step(["ecr", "--images=none"], capsys, **{missing: ""})
    assert output == ([], "::warning::The findings report was not sent.\n")


@pytest.mark.parametrize(
    ("mode", "code", "line"),
    [
        ("check", 2, "::error::The check did not run."),
        ("ask", 0, "::warning::The exceptions could not be read (no_answer)."),
    ],
)
def test_images_are_only_sent(
    mode: str, code: int, line: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Neither the reader nor the question is reached: the same line would also end a later failure.
    monkeypatch.setattr("sender.main.ecr.scan", lambda *_: pytest.fail("the images were read"))
    monkeypatch.setattr(main, "_ask", lambda *_: pytest.fail("the exceptions were asked for"))
    # With everything that sending needs, so that only the mode stops it.
    environ = {send.URL_VARIABLE: "https://reception.example/reports"}
    environ |= {send.TOKEN_URL_VARIABLE: "https://token.example/id?v=2", send.TOKEN_REQUEST_VARIABLE: "fake-request"}
    runtime = send.Runtime(environ, lambda *_, **__: pytest.fail("no request"))
    assert main.main(["ecr", "--images=none", f"--mode={mode}"], runtime) == code
    assert capsys.readouterr().out.startswith(line)


def test_check_stops_and_ask_hands_on_the_answer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607 - a fixed command
    (tmp_path / "output").write_text("")
    environ = {"GITHUB_REPOSITORY_ID": "7", "GITHUB_REF_NAME": "main", "GITHUB_OUTPUT": str(tmp_path / "output")}
    runtime = send.Runtime(environ, lambda *_, **__: pytest.fail("no token, no request"))
    check = ["checkov", "--mode=check", "--repository", str(tmp_path), "--rules", str(tmp_path)]
    assert main.main(check, runtime) == 2
    assert main.main(["pip-audit", "--mode=check", "--unknown"], runtime) == 2
    assert main.main(["pip-audit", "--mode=ask"], runtime) == 0
    assert (tmp_path / "output").read_text() == 'exceptions={"exceptions":"no_token"}\n'
    assert "The exceptions could not be read (no_token)." in capsys.readouterr().out


def software(tmp_path: Path) -> list[str]:
    """A repository with one vulnerable requirement, and the arguments of a tool that says so."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607 - a fixed command
    (tmp_path / "requirements.txt").write_text("samplelib==1.0 --hash=sha256:00\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "requirements.txt"], check=True)  # noqa: S603, S607
    found = {"name": "samplelib", "version": "1.0", "vulns": [{"id": "X-1", "aliases": [], "fix_versions": []}]}
    tool = tmp_path / "fake-python"
    tool.write_text(
        '#!/bin/sh\ncase "$*" in *--version*) echo pip-audit 2.0.0;; '
        f"*) echo '{json.dumps({'dependencies': [found]})}'; exit 1;; esac\n"
    )
    tool.chmod(0o755)
    return ["pip-audit", "--repository", str(tmp_path), "--python", str(tool)]


def answered(tool: str, match: dict[str, object]) -> dict[str, object]:
    entry = {"result": "accepted", "until": "2999-01-01", "match": match}
    content = {"version": 1, "generated_at": datetime.now(UTC).isoformat(), "repository_id": 7, "tool": tool}
    return content | {"entries": [entry]}


def portal(content: object) -> send.Runtime:
    def transport(method: str, url: str, *_: object, **__: object) -> tuple[int, bytes]:
        token = url.startswith("https://token.")
        return 200, b'{"value": "fake-token"}' if token else json.dumps(content).encode()

    environ = {
        send.URL_VARIABLE: "https://reception.example/reports",
        send.TOKEN_URL_VARIABLE: "https://token.example/id?v=2",
        send.TOKEN_REQUEST_VARIABLE: "fake-request",
        "GITHUB_REPOSITORY_ID": "7",
        "GITHUB_REF_NAME": "main",
    }
    return send.Runtime(environ, transport, sleep=lambda _: None)


@pytest.mark.parametrize(("package", "code"), [("samplelib", 0), ("otherlib", 1)])
def test_a_software_check_asks_and_ends_as_the_comparison(
    package: str, code: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    content = answered("pip-audit", {"package": package, "identifiers": ["X-1"]})
    assert main.main([*software(tmp_path), "--mode=check"], portal(content)) == code
    assert '"exceptions": "used"' in capsys.readouterr().out


@pytest.mark.parametrize(("base", "code"), [("release", 0), ("", 1)])
def test_a_check_of_checkov_reads_the_answer_for_the_branch_of_the_pull_request(
    base: str, code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = {"schema_version": 1, "tool": "checkov", "tool_version": "3", "result": "ok", "rules_run": ["SC-1"]}
    row = {"check_id": "SC-1", "check_name": "n", "file_path": "a.yaml", "resource": "R.a"}
    report |= {"targets": [{"path": ".", "files": ["a.yaml"], "results": 1}], "severities": []}
    report |= {"findings": [row | {"status": "FAILED", "line": 1}], "not_evaluated": [], "not_scanned": []}
    monkeypatch.setattr(main, "_scan", lambda _: json.dumps(report).encode())
    given = answered(Tool.CHECKOV, {"rule": "SC-1", "branch": "release", "resource": None})
    (tmp_path / "answer.json").write_text(json.dumps(given))
    runtime = send.Runtime({"GITHUB_REPOSITORY_ID": "7", "GITHUB_REF_NAME": "main", "GITHUB_BASE_REF": base})
    arguments = ["checkov", "--mode=check", "--answer", str(tmp_path / "answer.json")]
    assert main.main(arguments, runtime) == code
    capsys.readouterr()


@pytest.mark.parametrize(("exceptions", "sent"), [("files", "failed"), ("api", "ok")])
def test_with_the_api_a_sent_scan_does_not_read_the_exclusion_file(
    exceptions: str, sent: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = software(tmp_path)
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/pip-audit-ignore.txt").write_text("badly written line of the file\n")
    posted, _ = step([*arguments, f"--exceptions={exceptions}"], capsys)
    assert json.loads(posted[0])["result"] == sent


def test_an_answer_too_large_for_the_next_job_says_so(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    content = answered("checkov", {"rule": "SC-1", "branch": "main", "resource": "x" * 200})
    content["entries"] = [content["entries"][0]] * 400  # type: ignore[index]
    runtime = portal(content)
    environ = dict(runtime.environ) | {"GITHUB_OUTPUT": str(tmp_path / "output")}
    assert main.main(["checkov", "--mode=ask"], replace(runtime, environ=environ)) == 0
    assert (tmp_path / "output").read_text() == 'exceptions={"exceptions":"no_answer"}\n'
    assert "::error::400 exceptions are too many" in capsys.readouterr().out


def test_the_script_runs_isolated_from_any_folder_and_never_fails(tmp_path: Path) -> None:
    command = [sys.executable, "-I", str(ROOT / "sender" / "main.py"), "pip-audit", "--repository", str(tmp_path)]
    done = subprocess.run(command, cwd=tmp_path, env={}, capture_output=True, text=True, timeout=60)  # noqa: S603
    assert done.returncode == 0
    assert done.stdout.splitlines()[-1] == "::warning::The findings report was not sent."
    assert done.stderr == ""
