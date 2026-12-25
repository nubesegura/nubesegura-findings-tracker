"""The closed list of fields that leaves the repository (design 3.6): everything else of a tool is discarded."""

import json
from collections.abc import Mapping
from typing import Any

from findings_tracker.domain.report import SCHEMA_VERSION, CheckovFinding, PipAuditFinding, Tool

MAX_RULE_NAME = 512


def report(tool: Tool, version: str, content: Mapping[str, object]) -> bytes:
    header = {"schema_version": SCHEMA_VERSION, "tool": tool.value, "tool_version": version, "result": "ok"}
    return json.dumps(header | dict(content)).encode()


def checkov_finding(row: Any, path: str, line: int) -> CheckovFinding:
    """`row` is a classified row of the rules repository."""
    return {
        "check_id": row.check_id,
        "check_name": row.title[:MAX_RULE_NAME],
        "file_path": path,
        "resource": row.resource,
        "status": row.status,
        "line": line,
    }


def pip_audit_finding(file: str, package: Mapping[str, Any], vulnerability: Mapping[str, Any]) -> PipAuditFinding:
    return {
        "file": file,
        "name": package["name"],
        "version": package["version"],
        "id": vulnerability["id"],
        "aliases": list(vulnerability["aliases"]),
        "fix_versions": list(vulnerability["fix_versions"]),
    }
