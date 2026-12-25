"""The Checkov scan with stand-ins for the functions of the rules repository and a recorded output of the tool."""

import json
import subprocess
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sender import checkov
from sender.evidence import ScanFailed

from findings_tracker.adapters.tools import checkov as reception
from findings_tracker.domain.report import CheckovReport, FailureReason, Tool, parse_report

FAKE_SECRET = "AKIA" + "FAKEFAKEFAKEFAKE"  # fake, in two parts for the scanners
RULES = ["SC-AWS-SAMPLE-001", "SC-AWS-SAMPLE-002"]
FILES = ["templates/app.yaml", "templates/.hidden/x.yaml", "other/moved.yaml", "README.md"]


def check(status: str, path: str = "/app.yaml", line: int = 7) -> dict[str, Any]:
    found = {"check_id": RULES[0], "check_name": "Sample rule", "file_path": path, "resource": "AWS::S3::Bucket.A"}
    return found | {"file_line_range": [line, line + 2], "code_block": [[line, FAKE_SECRET]], "status": status}


def output(parsing_errors: int = 0, path: str = "/app.yaml", version: str = "3.4.12") -> dict[str, Any]:
    results = {"failed_checks": [check("FAILED", path), check("NOT-EVALUATED", path, 20)]}
    return {"results": results, "summary": {"parsing_errors": parsing_errors, "checkov_version": version}}


@dataclass(frozen=True)
class Row:
    status: str
    check_id: str
    title: str
    file: str
    resource: str


def classify(document: dict[str, Any], applicable: list[str], *_: object) -> SimpleNamespace:
    statuses = {"passed_checks": "PASSED", "skipped_checks": "REJECTED-SKIP"}
    rows = [
        Row(statuses.get(section, c["status"]), c["check_id"], c["check_name"], c["file_path"], c["resource"])
        for section, checks in document["results"].items()
        for c in checks
    ]
    return SimpleNamespace(rows=rows)


class Rules:
    """The four modules of the rules repository, and the tool that the runner starts."""

    def __init__(self, root: Path, document: dict[str, Any], tool: Exception | None = None) -> None:
        self.document, self.tool = document, tool
        self.environment: dict[str, str] = {}
        (root / "docs" / "rules" / "aws").mkdir(parents=True)
        (root / "requirements.txt").write_text("checkov==3.4.12\n")
        row = "| Security Hub control | A.1 (LOW), A.2 (HIGH) |\n"
        (root / "docs" / "rules" / "aws" / f"{RULES[0]}.md").write_text(row)
        (root / "docs" / "rules" / "aws" / f"{RULES[1]}.md").write_text("No row.\n")
        catalog = SimpleNamespace(errors=[], controls=dict.fromkeys(RULES), cloud_dirs=[])
        self.catalog = SimpleNamespace(discover=lambda _: catalog)
        self.environments = SimpleNamespace(
            load_environments=lambda _: {}, check_against_catalog=lambda *_: [], controls_for=lambda *_: RULES
        )
        self.evaluate = SimpleNamespace(classify=classify)
        self.runner = self

    def set_aside_config(self, directory: Path) -> Any:
        return nullcontext(SimpleNamespace(workdir=directory))

    def build_command(self, *_: object) -> list[str]:
        return ["python", "-m", "checkov.main"]

    def run_checkov(self, command: list[str], cwd: Path, *, scan_root: Path, run: Any) -> Any:
        environment = {"CUSTOM_SCAN_ROOT": "root", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t", "FINDINGS_INGEST_URL": "u"}
        run(command, cwd=cwd, env=environment, timeout=5, capture_output=True)
        return self.document

    def process(self, command: list[str], *, env: dict[str, str], **_: object) -> subprocess.CompletedProcess[str]:
        self.environment = env
        if self.tool:
            raise self.tool
        return subprocess.CompletedProcess(command, 0, "", "")


def scan(tmp_path: Path, rules: Rules, folder: str = "templates/") -> bytes:
    (tmp_path / "repo" / "templates").mkdir(parents=True, exist_ok=True)
    options = checkov.Options(tmp_path / "rules", [folder], "prod", "tool-python")
    return checkov.scan(options, tmp_path / "repo", FILES, load=lambda _: rules, run=rules.process)


def test_the_report_names_every_rule_loaded_and_only_the_fields_of_the_contract(tmp_path: Path) -> None:
    rules = Rules(tmp_path / "rules", output())
    data = scan(tmp_path, rules)
    assert FAKE_SECRET.encode() not in data and str(tmp_path).encode() not in data
    report: CheckovReport = parse_report(data, Tool.CHECKOV)  # type: ignore[assignment]
    assert report["rules_run"] == RULES
    assert report["targets"] == [{"path": "templates", "files": ["templates/app.yaml"], "results": 2}]
    assert report["not_scanned"] == ["other/moved.yaml", "templates/.hidden/x.yaml"]
    assert [(row["file_path"], row["line"], row["status"]) for row in report["findings"]] == [
        ("templates/app.yaml", 7, "FAILED")
    ]
    assert len(report["not_evaluated"]) == 1
    assert report["severities"] == [{"check_id": RULES[0], "severity": "high"}]
    assert rules.environment["CUSTOM_SCAN_ROOT"] == "root"
    assert not {"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "FINDINGS_INGEST_URL"} & rules.environment.keys()
    assert reception.read(report)[0]


@pytest.mark.parametrize(
    ("document", "tool", "reason"),
    [
        (output(parsing_errors=1), None, FailureReason.FILE_NOT_AUDITED),
        (output(path="/unknown.yaml"), None, FailureReason.TOOL_ERROR),
        (output(version="9.9.9"), None, FailureReason.SETUP_FAILED),
        (output(), subprocess.TimeoutExpired("checkov", 5), FailureReason.TIMEOUT),
        (output(), OSError(), FailureReason.SETUP_FAILED),
    ],
)
def test_a_scan_that_proves_nothing_fails(
    tmp_path: Path, document: dict[str, Any], tool: Exception | None, reason: FailureReason
) -> None:
    with pytest.raises(ScanFailed) as failed:
        scan(tmp_path, Rules(tmp_path / "rules", document, tool))
    assert failed.value.reason == reason


def test_a_folder_without_templates_is_sent_without_results(tmp_path: Path) -> None:
    clean: dict[str, Any] = {"checkov_version": "3.4.12", "parsing_errors": 0}
    report = json.loads(scan(tmp_path, Rules(tmp_path / "rules", clean), folder="empty"))
    assert report["targets"] == [{"path": "empty", "files": [], "results": 0}]


def test_each_result_keeps_its_own_line_with_passed_and_inline_skipped_checks(tmp_path: Path) -> None:
    document = output()
    document["results"]["passed_checks"] = [check("PASSED", line=1)]
    document["results"]["skipped_checks"] = [check("SKIPPED", line=40)]
    report = json.loads(scan(tmp_path, Rules(tmp_path / "rules", document)))
    assert [(row["status"], row["line"]) for row in report["findings"]] == [("FAILED", 7), ("REJECTED-SKIP", 40)]


@pytest.mark.parametrize("name", ["templates/app.json", "templates/app.template"])
def test_a_json_template_with_a_byte_order_mark_is_not_audited(tmp_path: Path, name: str) -> None:
    (tmp_path / "repo" / "templates").mkdir(parents=True)
    (tmp_path / "repo" / name).write_text("\ufeff{}", encoding="utf-8")
    rules = Rules(tmp_path / "rules", output())
    options = checkov.Options(tmp_path / "rules", ["templates"], "prod", "tool-python")
    with pytest.raises(ScanFailed) as failed:
        checkov.scan(options, tmp_path / "repo", [*FILES, name], load=lambda _: rules, run=rules.process)
    assert failed.value.reason == FailureReason.FILE_NOT_AUDITED
