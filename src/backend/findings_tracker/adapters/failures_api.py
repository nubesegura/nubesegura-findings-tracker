"""The parameters and the answers of the routes of the Security Hub source (design of spec 006, section 7)."""

import json
import re
from collections.abc import Mapping
from datetime import datetime

from findings_tracker.adapters.http_api import MAX_LIST_BYTES, query_of
from findings_tracker.application.read_failures import (
    AccountsView,
    FailureDetail,
    FailurePage,
    Filters,
    ShownFailure,
)
from findings_tracker.application.read_report import InvalidParameterError
from findings_tracker.domain.sechub_accounts import AccountSummary
from findings_tracker.domain.sechub_report import LINK_PREFIX, SechubSeverity
from findings_tracker.domain.sechub_rules import Event, Status

_IDENTIFIER = r"[0-9a-f]{32}"
_REGION = r"[a-z0-9-]{1,32}"
_CONTROL = r"[A-Za-z0-9._-]{1,64}"
_CURSOR = rf"[1-5]#[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9:]{{8}}\+00:00#{_IDENTIFIER}"
_SEVERITIES = {severity.value: severity for severity in SechubSeverity}
_NOT_EVALUATED = "not_evaluated"
_STATES = frozenset({*(status.value for status in Status), _NOT_EVALUATED})


def _formatted(value: object, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise InvalidParameterError
    return value


def _optional(query: Mapping[str, object], name: str, pattern: str) -> str | None:
    return _formatted(query[name], pattern) if name in query else None


def failures_query(event: object) -> tuple[Filters, str | None]:
    query = query_of(event, "account", "region", "control", "severity", "state", "cursor")
    severity = None
    if "severity" in query:
        severity = _SEVERITIES[_formatted(query["severity"], "|".join(_SEVERITIES))]
    state = _optional(query, "state", "|".join(_STATES))
    filters = Filters(
        _optional(query, "account", _IDENTIFIER),
        _optional(query, "region", _REGION),
        _optional(query, "control", _CONTROL),
        severity,
        Status(state) if state not in (None, _NOT_EVALUATED) else None,
        state == _NOT_EVALUATED,
    )
    return filters, _optional(query, "cursor", _CURSOR)


def failure_path(event: object) -> str:
    query_of(event)
    path = event.get("pathParameters") if isinstance(event, dict) else None
    return _formatted(path.get("finding_id") if isinstance(path, dict) else None, _IDENTIFIER)


def _time(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def _account(summary: AccountSummary) -> dict[str, object]:
    account = summary.account
    return {
        "ref": account.ref,
        "name": account.shown_name,
        "id_ending": account.id_ending,
        "state": summary.state.value,
        "open_by_severity": {severity.value: summary.open_by_severity[severity] for severity in SechubSeverity},
        "suppressed": summary.suppressed,
        "controls_not_evaluated": summary.controls_not_evaluated,
        "last_report_at": _time(account.last_report_at),
    }


def accounts_body(view: AccountsView) -> Mapping[str, object]:
    failed = view.failed_reading
    return {
        "generated_at": _time(view.at),
        "report_at": _time(view.report_at),
        "old": view.old,
        "failed_reading": {"source": failed.source.value, "at": _time(failed.at), "reason": failed.reason.value}
        if failed
        else None,
        "accounts": [_account(each) for each in view.accounts],
    }


def _row(shown: ShownFailure) -> dict[str, object]:
    finding, account = shown.finding, shown.account
    url = finding.remediation_url
    return {
        "finding_id": finding.finding_id,
        "account": {"ref": account.ref, "name": account.name, "id_ending": account.id_ending},
        "region": finding.identity.region,
        "control": finding.identity.control_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "state": finding.status.value,
        "not_evaluated_since": _time(finding.not_evaluated_since),
        "resource": finding.resource_id,
        "resource_type": finding.resource_type,
        "repo_name": finding.repo_name,
        "days_open": shown.days_open,
        "days_left": shown.days_left,
        "overdue": shown.overdue,
        "opened_at": _time(finding.opened_at),
        "open_since": _time(finding.open_since),
        "solved_at": _time(finding.solved_at),
        "first_seen": _time(finding.first_seen),
        # Checked when the report was read, and again before it is given.
        "remediation_url": url if url and url.startswith(LINK_PREFIX) else None,
    }


def failures_body(page: FailurePage) -> Mapping[str, object]:
    rows: list[dict[str, object]] = []
    size, following = 0, page.next
    for shown in page.failures:
        row = _row(shown)
        # As in the list of findings: the body is written twice as JSON.
        size += len(json.dumps(json.dumps(row)))
        if rows and size > MAX_LIST_BYTES:
            following = page.positions[len(rows) - 1]
            break
        rows.append(row)
    return {
        "generated_at": _time(page.at),
        "total": page.total,
        "regions": list(page.regions),
        "controls": list(page.controls),
        "failures": rows,
        "next": following,
    }


def _event(event: Event) -> dict[str, object]:
    return {
        "type": event.type.value,
        "at": _time(event.at),
        "run_id": event.run_id,
        "cause": event.cause.value if event.cause else None,
    }


def failure_body(detail: FailureDetail) -> Mapping[str, object]:
    return _row(detail.shown) | {
        "last_seen": _time(detail.last_seen),
        "suppressed_since": _time(detail.shown.finding.suppressed_since),
        "history": [_event(each) for each in detail.events],
    }
