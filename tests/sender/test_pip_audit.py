"""The pip-audit scan of the requirement files of a disposable folder, with recorded answers of the tool."""

import json
import subprocess
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from sender import main, pip_audit, send
from sender.evidence import ScanFailed

from findings_tracker.domain.report import FailureReason, PipAuditReport, Tool, parse_report

FILES = [
    "requirements.txt",
    "requirements.lock",
    "app/requirements-dev.txt",
    "scripts/function-requirements.lock",
    "web/pubspec.lock",
    "requirements.in",
]
VULNERABLE = {"id": "PYSEC-0000-0001", "aliases": ["GHSA-fake"], "fix_versions": ["9"], "description": "never sent"}
ANSWER = {
    "dependencies": [
        {"name": "sample-package", "version": "1.0", "vulns": [VULNERABLE]},
        {"name": "private-package", "skip_reason": "not found"},
    ]
}


class Audit:
    def __init__(self, stdout: str = json.dumps(ANSWER), code: int = 1, error: Exception | None = None) -> None:
        self.stdout, self.code, self.error = stdout, code, error
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "pip-audit 2.0.0\n", "")
        self.commands.append(command)
        if self.error:
            raise self.error
        return subprocess.CompletedProcess(command, self.code, self.stdout, "")


def repository(tmp_path: Path, ignored: str = "") -> Path:
    for name in FILES:
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text('sample-package==1.0\nOnly_Windows==2.0 ; sys_platform == "win32"\n')
    (tmp_path / ".github").mkdir()
    (tmp_path / pip_audit.IGNORE_FILE).write_text(ignored)
    return tmp_path


def test_each_requirement_file_is_audited_and_what_was_skipped_is_not_evaluated(tmp_path: Path) -> None:
    audit = Audit()
    ignored = "# accepted\nrequirements.lock GHSA-fake  # DEV-1, 2027-01-01\n"
    data = pip_audit.scan("tool-python", repository(tmp_path, ignored), FILES, run=audit)
    assert str(tmp_path).encode() not in data and b"never sent" not in data
    report: PipAuditReport = parse_report(data, Tool.PIP_AUDIT)  # type: ignore[assignment]
    # The `.txt` with a `.lock` of its name is left to the lock; the lock of another language is not Python.
    audited = ["app/requirements-dev.txt", "requirements.lock", "scripts/function-requirements.lock"]
    assert report["targets"] == [{"path": name, "packages": 1} for name in audited]
    assert report["not_scanned"] == []
    assert {row["name"] for row in report["not_evaluated"]} == {"private-package", "only-windows"}
    # C19: an exclusion applies only to its file.
    assert [command[-2:] == ["--ignore-vuln", "GHSA-fake"] for command in audit.commands] == [False, True, False]
    assert "--disable-pip" in audit.commands[0]


@pytest.mark.parametrize(
    ("audit", "reason"),
    [
        (Audit(stdout="", code=1), FailureReason.FILE_NOT_AUDITED),
        (Audit(stdout='{"dependencies": [{"name": "a"}]}', code=0), FailureReason.FILE_NOT_AUDITED),
        (Audit(stdout='{"dependencies": []}', code=1), FailureReason.FILE_NOT_AUDITED),
        (Audit(error=subprocess.TimeoutExpired("pip-audit", 1)), FailureReason.TIMEOUT),
    ],
)
def test_one_file_that_is_not_audited_fails_the_scan(tmp_path: Path, audit: Audit, reason: FailureReason) -> None:
    with pytest.raises(ScanFailed) as failed:
        pip_audit.scan("tool-python", repository(tmp_path), FILES, run=audit)
    assert failed.value.reason == reason


def test_an_exclusion_that_cannot_be_read_fails_the_scan(tmp_path: Path) -> None:
    with pytest.raises(ScanFailed) as failed:
        pip_audit.scan("tool-python", repository(tmp_path, "requirements.lock --no-deps\n"), FILES, run=Audit())
    assert failed.value.reason == FailureReason.SETUP_FAILED


@pytest.mark.parametrize(
    "lines",
    [
        'sample-package==1.0 ; sys_platform == "linux"\nsample-package==0.9 ; sys_platform == "win32"\n',
        "sample-package==1.0\n  Other_Package[extra] == 2.0\n",
        "\ufeffother-package==2.0\nsample-package==1.00\n",
    ],
)
def test_a_pinned_version_that_was_not_audited_is_not_evaluated(tmp_path: Path, lines: str) -> None:
    (tmp_path / "requirements.txt").write_text(lines, encoding="utf-8")
    answer = {"dependencies": [{"name": "sample-package", "version": "1.0", "vulns": []}]}
    audit = Audit(stdout=json.dumps(answer), code=0)
    report = json.loads(pip_audit.scan("tool-python", tmp_path, ["requirements.txt"], run=audit))
    expected = "sample-package" if "0.9" in lines else "other-package"
    assert report["not_evaluated"] == [{"file": "requirements.txt", "name": expected}]


def test_a_skipped_line_that_is_not_a_package_name_fails_the_scan_and_never_leaves(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    line = "https://dummy-credential@host.example/archive.tar.gz --hash=sha256:00"
    (tmp_path / "requirements.txt").write_text(f"{line}\n")
    answer = {"dependencies": [{"name": line.replace("_", "-"), "skip_reason": "URL requirement"}]}
    monkeypatch.setattr(main, "tracked_files", lambda _: ["requirements.txt"])
    monkeypatch.setattr(pip_audit, "scan", partial(pip_audit.scan, run=Audit(stdout=json.dumps(answer), code=0)))
    sent: list[bytes] = []
    monkeypatch.setattr(send, "send_report", lambda data, *_: sent.append(data))

    main.main(["pip-audit", "--repository", str(tmp_path)], send.Runtime({}))

    assert json.loads(sent[0])["reason"] == "file_not_audited"
    assert b"dummy-credential" not in sent[0]
    assert "dummy-credential" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("line", ["-r base.txt", "--requirement=base.txt", "  -rbase.txt"])
def test_a_file_that_includes_another_is_not_audited(tmp_path: Path, line: str) -> None:
    (tmp_path / "requirements.txt").write_text(f"{line}\n")
    with pytest.raises(ScanFailed) as failed:
        pip_audit.scan("tool-python", tmp_path, ["requirements.txt"], run=Audit())
    assert failed.value.reason == FailureReason.FILE_NOT_AUDITED
