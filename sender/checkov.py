"""Checkov with the organization's rules only, through the functions of the checkout of the rules repository."""

import codecs
import importlib
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, Literal, cast

from findings_tracker.domain.report import CheckovNotEvaluated, FailureReason, RuleSeverity, Severity, Tool
from findings_tracker.domain.severity import highest
from sender.evidence import Run, ScanFailed, execute
from sender.fields import checkov_finding, report

TEMPLATE_SUFFIXES = (".yaml", ".yml", ".json", ".template", ".tf")
# Checkov reads a JSON template that starts with one of these as empty, without an error.
_MARKS = (codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
# What the runner of the rules sets and Checkov needs.
RULE_VARIABLES = ("CUSTOM_SCAN_ROOT", "PYTHONPATH", "LOG_LEVEL", "CHECKOV_CHECK_FAIL_LEVEL")
_HUB_ROW = re.compile(r"^\| Security Hub control \|(.*)\|", re.MULTILINE)


@dataclass(frozen=True)
class Options:
    rules: Path
    folders: Sequence[str]
    environment: str
    # The interpreter that has Checkov installed.
    python: str


def load_rules(root: Path) -> Any:
    sys.path.insert(0, str(root))
    names = ("catalog", "environments", "evaluate", "runner")
    return SimpleNamespace(**{name: importlib.import_module(f"scripts.custom_scan.{name}") for name in names})


def _applicable(rules: Any, options: Options) -> tuple[list[str], list[Path]]:
    """Every rule that Checkov is told to load. The runner fails if one of them does not load or crashes."""
    catalog = rules.catalog.discover(options.rules / "rules")
    controls = rules.environments.load_environments(options.rules / "rules" / "environments.yaml")
    selected = rules.environments.controls_for(controls, options.environment)
    if catalog.errors or rules.environments.check_against_catalog(controls, set(catalog.controls)) or not selected:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    return selected, catalog.cloud_dirs


def _severities(root: Path, selected: list[str]) -> list[RuleSeverity]:
    """The highest severity of the "Security Hub control" row of the document of each rule."""
    rows: list[RuleSeverity] = []
    for rule in selected:
        document = next(root.glob(f"docs/rules/*/{rule}.md"), None)
        if document is None:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        found = _HUB_ROW.search(document.read_text(encoding="utf-8"))
        words = re.findall(r"\((CRITICAL|HIGH|MEDIUM|LOW)\)", found[1] if found else "")
        severity = highest(Severity(word.lower()) for word in words)
        if severity and rule.startswith("SC-"):
            # The row of the documents has only these four words.
            value = cast("Literal['critical', 'high', 'medium', 'low']", severity.value)
            rows.append({"check_id": rule, "severity": value})
    return rows


def _run_folder(
    rules: Any, options: Options, directory: Path, selected: list[str], external: list[Path], run: Run
) -> tuple[list[Any], dict[tuple[str, str, str], list[int]], str]:
    """The classified rows of one folder, the line of each one that did not pass, and the version of Checkov."""

    def isolated(command: list[str], *, env: dict[str, str], timeout: float, cwd: Path, **_: object) -> Any:
        extra = {name: env[name] for name in RULE_VARIABLES if name in env}
        return execute(command, seconds=timeout, cwd=cwd, extra=extra, run=run)

    with rules.runner.set_aside_config(directory) as aside:
        command = rules.runner.build_command(directory.resolve(), selected, external)
        command[0] = options.python
        document = rules.runner.run_checkov(command, aside.workdir, scan_root=directory, run=isolated)
    frameworks = document if isinstance(document, list) else [document]
    # A clean scan can be a summary alone.
    summaries = [framework.get("summary", framework) for framework in frameworks]
    if any(summary["parsing_errors"] for summary in summaries):
        raise ScanFailed(FailureReason.FILE_NOT_AUDITED)
    lines: dict[tuple[str, str, str], list[int]] = {}
    for framework in frameworks:
        for section in ("failed_checks", "skipped_checks"):
            for check in framework.get("results", {}).get(section, []):
                key = (check["check_id"], check["file_path"], check["resource"])
                lines.setdefault(key, []).append(check["file_line_range"][0])
    # No central exceptions: a result with one stays open (design 3.2).
    rows = rules.evaluate.classify(document, selected, [], "", "", date.today()).rows
    return rows, lines, summaries[0]["checkov_version"]


def scan(
    options: Options,
    repository: Path,
    tracked: Sequence[str],
    *,
    load: Callable[[Path], Any] = load_rules,
    run: Run = subprocess.run,
) -> bytes:
    rules = load(options.rules)
    selected, external = _applicable(rules, options)
    pinned = re.search(r"^checkov==(\S+)", (options.rules / "requirements.txt").read_text(), re.MULTILINE)
    templates = [name for name in tracked if name.endswith(TEMPLATE_SUFFIXES)]
    targets, findings, not_evaluated, scanned = [], [], list[CheckovNotEvaluated](), set[str]()
    version = pinned[1] if pinned else ""
    for folder in (PurePosixPath(name).as_posix() for name in options.folders):
        prefix = "" if folder == "." else f"{folder}/"
        # Checkov does not read hidden folders or `node_modules`: what is in them was not scanned.
        files = [
            name
            for name in templates
            if name.startswith(prefix)
            and not any(part.startswith(".") or part == "node_modules" for part in name[len(prefix) :].split("/"))
        ]
        for name in files:
            template = repository / name
            if (
                name.endswith((".json", ".template"))
                and template.is_file()
                and template.read_bytes().startswith(_MARKS)
            ):
                raise ScanFailed(FailureReason.FILE_NOT_AUDITED)
        rows, lines, found = (
            _run_folder(rules, options, repository / folder, selected, external, run) if files else ([], {}, version)
        )
        if not pinned or found != pinned[1]:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        for row in rows:
            path = PurePosixPath(folder, row.file.lstrip("/")).as_posix()
            if path not in files:
                raise ScanFailed(FailureReason.TOOL_ERROR)
            if row.status == "PASSED":
                continue
            line = lines[row.check_id, row.file, row.resource].pop(0)
            if row.status == "NOT-EVALUATED":
                not_evaluated.append({"check_id": row.check_id, "file_path": path, "resource": row.resource})
            else:
                findings.append(checkov_finding(row, path, line))
        targets.append({"path": folder, "files": files, "results": len(rows)})
        scanned.update(files)
    content = {
        "targets": targets,
        "rules_run": selected,
        "findings": findings,
        "severities": _severities(options.rules, selected),
        "not_evaluated": not_evaluated,
        "not_scanned": sorted(set(templates) - scanned),
    }
    return report(Tool.CHECKOV, version, content)
