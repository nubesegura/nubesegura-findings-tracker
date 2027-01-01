"""What covers a finding (design 2.3, criteria 2.1 to 2.3 and 2.7)."""

from dataclasses import replace
from datetime import UTC, date, datetime

import pytest

from findings_tracker.domain.coverage import (
    CheckovMark,
    CheckovScope,
    Entry,
    GitleaksMark,
    Match,
    PipAuditMark,
    Result,
    SoftwareScope,
    covering,
    dates_at_places,
    days_used,
    match_of,
    values_of,
)
from findings_tracker.domain.identity import CheckovIdentity, GitleaksIdentity, Identity, PipAuditIdentity

TODAY = date(2030, 1, 21)
REPOSITORY = 1
CHECKOV = CheckovIdentity("SC-AWS-S3-002", "template.yaml", "AWS::S3::Bucket.Logs", 1)
SOFTWARE = PipAuditIdentity("app/requirements.txt", "samplelib", frozenset({"SAMPLE-1", "ALIAS-1"}))
LEAK = GitleaksIdentity("generic-api-key", "src/sample.txt", "a" * 40, frozenset({"a" * 40}), 1, False, 12)


def accepted(match: Match, last_day: date = TODAY, **changes: object) -> Entry:
    return replace(Entry(REPOSITORY, Result.ACCEPTED, match, last_day, id="e"), **changes)  # type: ignore[arg-type]


def mark(match: Match, result: Result = Result.FALSE_POSITIVE, **changes: object) -> Entry:
    return replace(Entry(REPOSITORY, result, match, id="m"), **changes)  # type: ignore[arg-type]


def results(entry: Entry, *identities: Identity, branch: str = "main") -> list[Result | None]:
    found = covering([entry], identities, repository_id=REPOSITORY, branch=branch, today=TODAY)
    return [each.result if each else None for each in found]


@pytest.mark.parametrize(
    ("scope", "covered"),
    [
        (CheckovScope("SC-AWS-S3-002", "main", "AWS::S3::Bucket.Logs"), True),
        (CheckovScope("SC-AWS-S3-002", "*", None), True),
        (CheckovScope("SC-AWS-S3-002", "develop", None), False),
        (CheckovScope("SC-AWS-S3-002", "main", "AWS::S3::Bucket.Other"), False),
        (CheckovScope("SC-AWS-S3-003", "main", None), False),
        (SoftwareScope("samplelib", frozenset({"ALIAS-1"})), False),
    ],
)
def test_a_checkov_exception_compares_rule_branch_and_resource(scope: Match, covered: bool) -> None:
    assert results(accepted(scope), CHECKOV) == [Result.ACCEPTED if covered else None]


def test_a_software_exception_covers_any_identifier_in_every_file() -> None:
    entry = accepted(SoftwareScope("samplelib", frozenset({"ALIAS-1", "OTHER"})))
    others = (replace(SOFTWARE, file="requirements.txt"), replace(SOFTWARE, package="otherlib"))
    assert results(entry, SOFTWARE, *others) == [Result.ACCEPTED, Result.ACCEPTED, None]
    assert results(replace(entry, repository_id=2), SOFTWARE) == [None]


def test_a_pip_audit_mark_keeps_to_its_file() -> None:
    entry = mark(PipAuditMark("app/requirements.txt", "samplelib", frozenset({"SAMPLE-1"})))
    other = replace(SOFTWARE, file="requirements.txt")
    assert results(entry, SOFTWARE, other) == [Result.FALSE_POSITIVE, None]


def test_a_second_secret_in_a_marked_line_stays_open() -> None:
    entry = mark(GitleaksMark("generic-api-key", "src/sample.txt", "a" * 40, 12, 1), Result.REVOKED)
    assert results(entry, LEAK) == [Result.REVOKED]
    # With one more result at the place, none of them hides behind the mark.
    assert results(entry, LEAK, replace(LEAK, number=2)) == [None, None]
    assert results(entry, replace(LEAK, origin_line=13), replace(LEAK, first_commit="b" * 40)) == [None, None]


def test_a_checkov_mark_covers_up_to_its_count() -> None:
    entry = mark(CheckovMark("SC-AWS-S3-002", "template.yaml", "AWS::S3::Bucket.Logs", 2))
    second, third = replace(CHECKOV, number=2), replace(CHECKOV, number=3)
    assert results(entry, CHECKOV, second) == [Result.FALSE_POSITIVE] * 2
    assert results(entry, CHECKOV, second, third) == [None] * 3


def test_an_entry_covers_until_the_end_of_its_last_day_and_not_after_it_was_ended() -> None:
    entry = accepted(CheckovScope("SC-AWS-S3-002", "*", None))
    assert results(entry, CHECKOV) == [Result.ACCEPTED]
    assert results(replace(entry, last_day=date(2030, 1, 20)), CHECKOV) == [None]
    assert results(replace(entry, ended=TODAY), CHECKOV) == [None]
    # An exception without a date is not a mark: it covers nothing.
    assert results(replace(entry, last_day=None), CHECKOV) == [None]


def test_a_mark_goes_before_an_exception_and_then_the_latest_date() -> None:
    short = accepted(CheckovScope("SC-AWS-S3-002", "*", None), id="short")
    long = accepted(CheckovScope("SC-AWS-S3-002", "main", None), date(2030, 3, 1), id="long")
    marked = mark(CheckovMark("SC-AWS-S3-002", "template.yaml", "AWS::S3::Bucket.Logs", 1))

    def first(*entries: Entry) -> str:
        [found] = covering(entries, [CHECKOV], repository_id=REPOSITORY, branch="main", today=TODAY)
        assert found
        return found.id

    assert first(short, long) == "long"
    assert first(long, marked, short) == "m"


def test_covered_days_pause_the_deadline() -> None:
    # Design 2.3: opened on 1 January and accepted from 6 to 20 January: on the 21st, 5 days used.
    scope = CheckovScope("SC-AWS-S3-002", "*", None)
    entry = accepted(scope, date(2030, 1, 20), registered=date(2030, 1, 6))
    opened = date(2030, 1, 1)
    assert days_used([entry], opened, TODAY) == 5
    # Overlaps count once, a withdrawal ends the range and nothing before the opening counts.
    other = replace(entry, registered=date(2029, 12, 1), ended=date(2030, 1, 8))
    assert days_used([entry, other], opened, TODAY) == 0
    assert days_used([other], opened, TODAY) == 13
    assert days_used([replace(entry, last_day=None, result=Result.FALSE_POSITIVE)], opened, TODAY) == 5


def test_a_match_has_exactly_its_keys() -> None:
    leak = GitleaksMark("rule", "file", "a" * 40, 3, 1)
    assert match_of(Result.REVOKED, values_of(leak)) == leak
    scope = SoftwareScope("samplelib", frozenset({"B", "A"}))
    assert values_of(scope) == {"package": "samplelib", "identifiers": ["A", "B"]}
    assert match_of(Result.ACCEPTED, values_of(scope)) == scope
    for result, values in (
        (Result.ACCEPTED, values_of(scope) | {"file": "x"}),
        (Result.FALSE_POSITIVE, values_of(scope)),
        (Result.REVOKED, {"file": "x", "package": "p", "identifiers": ["A"]}),
        (Result.FALSE_POSITIVE, values_of(leak) | {"line": "3"}),
        (Result.ACCEPTED, {"package": "p", "identifiers": []}),
    ):
        with pytest.raises(ValueError):
            match_of(result, values)


def test_the_dates_of_a_place_are_grouped_and_oldest_first() -> None:
    first, second, third = (datetime(2030, 1, day, tzinfo=UTC) for day in (1, 2, 3))
    identities: list[Identity] = [CHECKOV, LEAK, replace(CHECKOV, number=2)]

    assert dates_at_places(identities, [third, second, first]) == [[first, third], [second], [first, third]]
