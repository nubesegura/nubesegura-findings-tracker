"""The sending step from end to end: a failed scan is sent as such, and nothing makes the workflow fail."""

import gzip
import json
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest
from sender import main, send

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


def test_the_script_runs_isolated_from_any_folder_and_never_fails(tmp_path: Path) -> None:
    command = [sys.executable, "-I", str(ROOT / "sender" / "main.py"), "pip-audit", "--repository", str(tmp_path)]
    done = subprocess.run(command, cwd=tmp_path, env={}, capture_output=True, text=True, timeout=60)  # noqa: S603
    assert done.returncode == 0
    assert done.stdout.splitlines()[-1] == "::warning::The findings report was not sent."
    assert done.stderr == ""
