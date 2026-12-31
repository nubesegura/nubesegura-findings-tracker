"""The requests and answers of the exceptions that only read (design 3.1); `http_api` authorizes them."""

import re
from collections.abc import Mapping

from findings_tracker.adapters.http_api import finding_row, query_of
from findings_tracker.application.read_exceptions import (
    AuditedOperation,
    ExceptionDetail,
    ExceptionList,
    FormData,
    ShownException,
    ShownHook,
)
from findings_tracker.application.read_report import InvalidParameterError
from findings_tracker.domain.coverage import values_of

# 32 hex; the exception of a hook starts with `h`.
_ID = r"h?[0-9a-f]{32}"


def exception_path(event: object) -> str:
    query_of(event)
    path = event.get("pathParameters") if isinstance(event, dict) else None
    value = path.get("id") if isinstance(path, dict) else None
    if not isinstance(value, str) or not re.fullmatch(_ID, value):
        raise InvalidParameterError
    return value


def _hook_body(shown: ShownHook) -> dict[str, object]:
    record, key = shown.record, shown.key
    return {
        "id": record.id,
        "type": record.type.value,
        "state": shown.state.value,
        "version": record.version,
        "repository_id": None,
        "repository": None,
        "scope": {
            "account_id": record.account_id,
            "exception_key": record.exception_key,
            "region": key.region if key else None,
            "stack_name": key.stack_name if key else None,
            "control": key.control if key else None,
            "logical_id": key.logical_id if key else None,
        },
        "last_day": record.last_day.isoformat() if record.last_day else None,
        "days_left": shown.days_left,
        "reason": record.text("reason"),
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "created_by": record.text("created_by"),
        "updated_at": None,
        "updated_by": None,
        "findings_count": None,
        "pipeline_uses_it": False,
    }


def exception_body(shown: ShownException | ShownHook) -> dict[str, object]:
    """The entry, with the same fields in every answer."""
    if isinstance(shown, ShownHook):
        return _hook_body(shown)
    record = shown.record
    return {
        "id": record.id,
        "type": record.type.value,
        "state": shown.state.value,
        "version": str(record.version),
        "repository_id": record.repository_id,
        "repository": shown.repository,
        "scope": values_of(record.scope),
        "last_day": record.last_day.isoformat() if record.last_day else None,
        "days_left": shown.days_left,
        "reason": record.reason,
        "created_at": record.created_at.isoformat(),
        "created_by": record.created_by,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        "updated_by": record.updated_by,
        "findings_count": shown.findings_count,
        "pipeline_uses_it": shown.pipeline_uses_it,
    }


def exceptions_body(listed: ExceptionList) -> Mapping[str, object]:
    return {
        "generated_at": listed.at.isoformat(),
        "hooks": listed.hooks,
        "hooks_writable": listed.hooks_writable,
        "exceptions": [exception_body(each) for each in listed.exceptions],
    }


def _operation(operation: AuditedOperation) -> dict[str, object]:
    def values(state: Mapping[str, object] | None) -> dict[str, object] | None:
        return None if state is None else {name: state.get(name) for name in ("last_day", "reason")}

    return {
        "action": operation.action,
        "at": operation.at,
        "by": operation.by,
        "result": operation.result,
        "before": values(operation.before),
        "after": values(operation.after),
        "request": operation.request,
    }


def exception_detail_body(detail: ExceptionDetail) -> Mapping[str, object]:
    return exception_body(detail.shown) | {
        "findings": [finding_row(each) for each in detail.findings],
        "audit": [_operation(each) for each in detail.audit],
    }


def form_body(form: FormData) -> Mapping[str, object]:
    return {
        "repositories": [
            {
                "repository_id": each.repository_id,
                "repository": each.name,
                "branch": each.branch,
                "tools": [tool.value for tool in each.tools],
            }
            for each in form.repositories
        ],
        "checkov_rules": list(form.checkov_rules),
    }
