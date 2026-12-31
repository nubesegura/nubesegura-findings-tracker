"""The rules of the writes (design 3.1). Those of the reason, the resource, the branch and the date are the cases of the
controls portal."""

from datetime import date, timedelta
from typing import Any

import pytest

from findings_tracker.domain import registration
from findings_tracker.domain.registration import InvalidRegistrationError

TODAY = date(2030, 1, 21)
CHECKOV = {
    "type": "checkov",
    "repository_id": 7,
    "rule": "SC-AWS-S3-002",
    "branch": "main",
    "resource": "AWS::S3::Bucket.Logs",
    "last_day": "2030-02-15",
    "reason": "No fixed version yet.",
}
SOFTWARE = {"type": "software", "repository_id": 7, "package": "Sample_Lib", "vulnerability": "SAMPLE-1"} | {
    name: CHECKOV[name] for name in ("last_day", "reason")
}


def problems(body: dict[str, Any]) -> dict[str, str]:
    try:
        registration.registration(body, {7}, {"SC-AWS-S3-002"}, TODAY)
    except InvalidRegistrationError as error:
        return error.fields
    return {}


@pytest.mark.parametrize(
    ("reason", "problem"),
    [
        (None, "required"),
        ("     \n\n     \t     ", "required"),
        (7, "format"),
        ("   aaaaaaaaa   ", "too_short"),
        ("\U0001f600" * 9, "too_short"),
        ("\U0001f600" * 500, None),
        ("a" * 501, "too_long"),
        ("First line\nsecond line", "multiline"),
        ("First line\u2028second line", "multiline"),
        ("Accept\u200ded for now", "combined_emoji"),
        ("Accepted\tfor now", "hidden_character"),
        ("Accepted\u202efor now", "hidden_character"),
        ("Accepted \ud800 for now", "hidden_character"),
        ("\ufeffAccepted for now", "hidden_character"),
        ("\u3164" * 10, "hidden_character"),
        ("\ue000" * 10, "hidden_character"),
        ("\u2800" * 10, "hidden_character"),
    ],
)
def test_the_reason(reason: object, problem: str | None) -> None:
    assert problems(CHECKOV | {"reason": reason}).get("reason") == problem


@pytest.mark.parametrize(
    ("changed", "expected"),
    [
        ({"branch": "*"}, {}),
        ({"branch": "feature/*"}, {"branch": "format"}),
        ({"branch": "my branch"}, {"branch": "format"}),
        ({"branch": ""}, {"branch": "required"}),
        ({"resource": "AWS::S3::Bucket.*"}, {"resource": "wildcard"}),
        ({"resource": "a\tb"}, {"resource": "format"}),
        ({"resource": "   "}, {"resource": "format"}),
        ({"resource": ""}, {"resource": "format"}),
        ({"resource": None}, {"resource": "format"}),
        ({"rule": "SC-AWS-S3-999"}, {"rule": "not_in_catalog"}),
        ({"repository_id": 8}, {"repository_id": "not_in_catalog"}),
        ({"repository_id": "7"}, {"repository_id": "format"}),
        ({"account": "x"}, {"body": "unknown_field"}),
        ({"type": "hook"}, {"type": "format"}),
    ],
)
def test_what_an_exception_covers(changed: dict[str, object], expected: dict[str, str]) -> None:
    assert problems(CHECKOV | changed) == expected


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        (TODAY.isoformat(), None),
        ((TODAY + timedelta(days=180)).isoformat(), None),
        ((TODAY + timedelta(days=181)).isoformat(), "after_last_date"),
        ((TODAY - timedelta(days=1)).isoformat(), "before_first_date"),
        ("", "required"),
        ("2030-02-30", "not_a_date"),
        ("20300125", "not_a_date"),
        ("2030-01-25T00:00:00Z", "not_a_date"),
        ("2030-01-25\n", "not_a_date"),
    ],
)
def test_the_last_day(value: str, problem: str | None) -> None:
    assert problems(CHECKOV | {"last_day": value}).get("last_day") == problem


def test_software_names_one_package_and_one_vulnerability() -> None:
    assert registration.registration(SOFTWARE, {7}, set(), TODAY).package == "sample-lib"
    assert problems(SOFTWARE | {"package": "sample*", "vulnerability": ""}) == {
        "package": "wildcard",
        "vulnerability": "required",
    }


SCANNED = {
    "version": 1,
    "repository_id": 7,
    "tool": "gitleaks",
    "rule": "generic-api-key",
    "file": "src/sample.txt",
    "commit": "a" * 40,
    "line": 12,
    "count": 1,
}


@pytest.mark.parametrize(
    "changed",
    [
        {"value": "anything"},
        {"version": 2},
        {"tool": "other"},
        {"tool": ["gitleaks"]},
        {"file": "../outside"},
        {"file": "src/\u202esample.txt"},
        {"commit": "abc"},
        {"count": 0},
        {"count": 1001},
    ],
)
def test_a_pasted_finding_is_exactly_what_a_scan_prints(changed: dict[str, object]) -> None:
    body = {"mark": "revoked", "reason": "Revoked in the provider."}
    assert registration.mark(body | {"finding": SCANNED}).scanned

    with pytest.raises(InvalidRegistrationError) as refused:
        registration.mark(body | {"finding": SCANNED | changed})

    assert refused.value.fields == {"finding": "format"}
