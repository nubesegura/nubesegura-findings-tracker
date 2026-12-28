"""The report contract: samples, what is refused, and the published schema."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_args

import pytest
from jsonschema import Draft202012Validator

from findings_tracker.domain import report
from findings_tracker.domain.report import FailureReason, ReportError, ScanOrder, Tool

ROOT = Path(__file__).parents[2]
SCHEMA = json.loads((ROOT / "schemas/report.schema.json").read_text(encoding="utf-8"))
STATES = ("appeared", "kept", "solved", "reopened", "failed")


def sample(tool: Tool, state: str = "appeared") -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((ROOT / f"samples/{tool}/{state}.json").read_bytes())
    return loaded


def refusal(data: object, tool: Tool) -> tuple[FailureReason, str]:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    with pytest.raises(ReportError) as caught:
        report.parse_report(raw, tool)
    assert caught.value.path in report.FIELD_PATHS
    assert str(caught.value) == f"{caught.value.reason} at {caught.value.path}"
    assert caught.value.__cause__ is None
    return caught.value.reason, caught.value.path


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("tool", Tool)
def test_every_sample_is_valid_in_the_code_and_in_the_schema(tool: Tool, state: str) -> None:
    data = sample(tool, state)

    parsed = report.parse_report(json.dumps(data).encode(), tool)

    assert parsed == data
    assert Draft202012Validator(SCHEMA).is_valid(data)
    assert (parsed["result"] == "failed") == (state == "failed")


def test_the_published_schema_is_the_one_of_the_code() -> None:
    assert report.report_schema() == SCHEMA
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize(
    ("tool", "change", "path"),
    [
        (Tool.GITLEAKS, {"Secret": "planted-value"}, "$"),
        (Tool.GITLEAKS, {"findings": [{"Match": "planted-value"}]}, "findings[]"),
        (Tool.CHECKOV, {"tool_version": None}, "tool_version"),
        (Tool.CHECKOV, {"schema_version": 2}, "schema_version"),
        (Tool.CHECKOV, {"reason": "timeout"}, "$"),
        (Tool.CHECKOV, {"severities": [{"check_id": "CKV_AWS_1", "severity": "high"}]}, "severities[].check_id"),
        (Tool.PIP_AUDIT, {"targets": [{"path": "../requirements.txt", "packages": 1}]}, "targets[].path"),
        (Tool.PIP_AUDIT, {"targets": [{"path": "a\nb", "packages": 1}]}, "targets[].path"),
        (Tool.PIP_AUDIT, {"targets": [{"path": "a\ud800", "packages": 1}]}, "targets[].path"),
        (Tool.PIP_AUDIT, {"targets": [{"path": "r.txt", "packages": True}]}, "targets[].packages"),
        (Tool.PIP_AUDIT, {"targets": [{"path": "r.txt", "packages": 10**12}]}, "targets[].packages"),
        (Tool.GITLEAKS, {"targets": {"commits": 1}}, "targets.files"),
    ],
)
def test_a_wrong_field_is_refused_by_both(tool: Tool, change: dict[str, Any], path: str) -> None:
    data = sample(tool) | change

    assert refusal(data, tool) == (FailureReason.BAD_SCHEMA, path)
    assert not Draft202012Validator(SCHEMA).is_valid(data)


@pytest.mark.parametrize(
    "raw",
    [b"{", b"\xff\xfe", b'{"tool":NaN}', b'{"tool":1,"tool":2}', b"[" * 100_000, b"1" * 5_000],
    ids=["truncated", "not-utf8", "nan", "repeated-key", "deep", "huge-number"],
)
def test_hostile_bytes_are_bad_json(raw: bytes) -> None:
    assert refusal(raw, Tool.CHECKOV) == (FailureReason.BAD_JSON, "$")


def test_the_tool_of_the_report_must_be_the_one_of_the_request() -> None:
    assert refusal(sample(Tool.CHECKOV), Tool.GITLEAKS) == (FailureReason.UNSUPPORTED_TOOL, "tool")
    assert refusal(sample(Tool.CHECKOV) | {"tool": "trivy"}, Tool.CHECKOV) == (FailureReason.UNSUPPORTED_TOOL, "tool")
    assert refusal(b" " * (report.MAX_OPEN_BYTES + 1), Tool.CHECKOV) == (FailureReason.TOO_LARGE, "$")


def test_a_failed_mark_is_a_report_of_the_same_contract() -> None:
    mark = report.failed_mark(Tool.GITLEAKS, FailureReason.UNREDACTED_VALUE)

    assert report.parse_report(mark, Tool.GITLEAKS)["result"] == "failed"
    assert Draft202012Validator(SCHEMA).is_valid(json.loads(mark))


@pytest.mark.parametrize(
    ("name", "valid"),
    [("some-package", True), ("https://u@host/a.tar.gz --hash=sha256:0", False), ("Some.Package", False)],
)
def test_a_pip_audit_name_is_a_normalized_distribution_name(name: str, valid: bool) -> None:
    row = sample(Tool.PIP_AUDIT)["findings"][0] | {"name": name}
    for change, path in (
        ({"findings": [row]}, "findings[].name"),
        ({"not_evaluated": [{"file": "r.txt", "name": name}]}, "not_evaluated[].name"),
    ):
        data = sample(Tool.PIP_AUDIT) | change
        if valid:
            report.parse_report(json.dumps(data).encode(), Tool.PIP_AUDIT)
        else:
            assert refusal(data, Tool.PIP_AUDIT) == (FailureReason.BAD_SCHEMA, path)
        assert Draft202012Validator(SCHEMA).is_valid(data) is valid


def _lists(shape: report.Shape, path: str = "$") -> Iterator[tuple[str, report.ListOf]]:
    if isinstance(shape, report.ListOf):
        yield path, shape
        yield from _lists(shape.item, f"{path}[]")
    elif isinstance(shape, report.Record):
        for name, nested in shape.fields.items():
            yield from _lists(nested, name if path == "$" else f"{path}.{name}")


@pytest.mark.parametrize(("path", "shape"), [each for record in report.SHAPES.values() for each in _lists(record)])
def test_a_list_over_its_cap_is_too_large_before_its_elements_are_read(path: str, shape: report.ListOf) -> None:
    assert shape.maximum is not None
    with pytest.raises(ReportError) as caught:
        shape.check([None] * (shape.maximum + 1), path)

    assert (caught.value.reason, caught.value.path) == (FailureReason.TOO_LARGE, path)
    assert shape.schema()["maxItems"] == shape.maximum


def test_a_report_with_a_list_over_its_cap_is_too_large() -> None:
    data = sample(Tool.GITLEAKS) | {"exclusions": [{}] * 20_001}

    assert refusal(data, Tool.GITLEAKS) == (FailureReason.TOO_LARGE, "exclusions")
    assert not Draft202012Validator(SCHEMA).is_valid(data)


def test_every_text_is_listed_with_its_path_and_kind() -> None:
    parsed = report.parse_report(json.dumps(sample(Tool.CHECKOV)).encode(), Tool.CHECKOV)

    listed = {(path, kind) for path, kind, _ in report.text_fields(parsed)}

    assert ("findings[].check_name", "text") in listed
    assert ("findings[].resource", "identifier") in listed
    assert ("findings[].file_path", "path") in listed
    assert not any(path in {"tool", "result", "findings[].status"} for path, _ in listed)


@pytest.mark.parametrize(
    ("tool", "targets", "allow_empty", "empty"),
    [
        (Tool.CHECKOV, [{"path": "templates", "files": [], "results": 0}], False, True),
        (Tool.CHECKOV, [{"path": "templates", "files": ["templates/a.yaml"], "results": 0}], False, True),
        (Tool.CHECKOV, [], True, False),
        (Tool.PIP_AUDIT, [], False, True),
        (Tool.PIP_AUDIT, [{"path": "requirements.txt", "packages": 0}], False, True),
        (Tool.PIP_AUDIT, [], True, False),
        (Tool.GITLEAKS, {"commits": 0, "files": 3}, True, True),
    ],
)
def test_empty_scope(tool: Tool, targets: object, allow_empty: bool, empty: bool) -> None:
    parsed = report.parse_report(json.dumps(sample(tool) | {"targets": targets}).encode(), tool)

    assert report.is_empty_scope(parsed, frozenset({tool}) if allow_empty else frozenset()) is empty
    assert not report.is_empty_scope(report.parse_report(json.dumps(sample(tool)).encode(), tool), frozenset())


def test_the_object_key_keeps_the_order_of_the_scans() -> None:
    older, newer = ScanOrder(1, 9, 3), ScanOrder(1, 10, 1)

    assert str(older) < str(newer) < str(ScanOrder(2, 1, 1))
    key = report.report_key("T42", Tool.PIP_AUDIT, newer)
    assert key == "reports/T42/pip-audit/0001-0000000010-0001.json.gz"
    assert report.parse_report_key(key) == ("T42", Tool.PIP_AUDIT, newer)
    assert report.parse_report_key("summary/latest.txt") is None


def test_the_types_name_the_fields_of_the_contract() -> None:
    def names(typed: Any, shape: report.Record) -> None:
        assert set(typed.__annotations__) == set(shape.fields)
        for name, nested in shape.fields.items():
            annotation = typed.__annotations__[name]
            if isinstance(nested, report.ListOf) and isinstance(nested.item, report.Record):
                names(get_args(annotation)[0], nested.item)
            elif isinstance(nested, report.Record):
                names(annotation, nested)

    typed = {member.__name__: member for member in get_args(report.Report.__value__)}
    assert typed.keys() == report.SHAPES.keys()
    for name, shape in report.SHAPES.items():
        names(typed[name], shape)
