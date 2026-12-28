from dataclasses import replace

import pytest

from findings_tracker.domain.identity import (
    Attributes,
    CheckovIdentity,
    FindingKey,
    GitleaksIdentity,
    Numbers,
    Observation,
    PipAuditIdentity,
    Stored,
    accumulate,
    key_of,
    package_name,
    pair,
    with_free_key,
)


def leak(*commits: str, number: int = 1, line: int = 3, files_only: bool = False) -> GitleaksIdentity:
    """A leak of one rule and file whose first commit is the first one given."""
    return GitleaksIdentity("rule", "a.txt", commits[0], frozenset(commits), number, files_only, line)


def test_each_tool_has_a_versioned_key_without_the_line() -> None:
    checkov = CheckovIdentity("SC-1", "t/a.yaml", "R", 1)
    leak = GitleaksIdentity("rule", "a.txt", "a" * 40, frozenset({"a" * 40}), 1, False, 3)
    package = PipAuditIdentity("requirements.txt", "name", frozenset({"b", "a"}))
    keys = {key_of(identity) for identity in (checkov, leak, package)}
    assert len(keys) == 3
    assert all(str(key).startswith("K#v1#") for key in keys)
    assert key_of(replace(leak, origin_line=9, commits=frozenset(), files_only=True)) == key_of(leak)
    assert key_of(replace(checkov, number=2)) != key_of(checkov)


def test_package_names_are_normalized() -> None:
    assert package_name("Some__Name.x") == "some-name-x"


@pytest.mark.parametrize(
    ("seen", "stored", "chosen"),
    [
        (leak("1", "2", "3"), [(leak("2", "3", "4"), True), (leak("1"), True)], 1),
        (leak("1", "2"), [(leak("1", "2", "3"), True), (leak("1", "2", number=2), True)], 1),
        (leak("1", "2", "3"), [(leak("1"), True), (leak("1", "2", number=2), True)], 1),
        (leak("1"), [(leak("1"), False), (leak("1", number=2), True)], 1),
        (leak("1"), [(leak("1", number=2), True), (leak("1"), True)], 1),
        # A leak that the history has seen, before one only of the files.
        (leak("1"), [(leak("1", files_only=True), True), (leak("1", number=2), True)], 1),
        # The commits go before the line.
        (leak("1", "2"), [(leak("1", "2", line=7), True), (leak("1", number=2), True)], 0),
        (leak("1", "2", "3"), [(leak("1", "2", line=7), True), (leak("1", number=2), True)], 0),
        # The line says nothing between values of another first commit.
        (leak("9", "1"), [(leak("1", line=7), True), (leak("1", number=2), True)], 0),
        # The line goes before the state: the finding of the excluded line is the one that closes.
        (leak("1"), [(leak("1", line=9), True), (leak("1", number=2), False)], 1),
    ],
    ids=[
        "first-commit",
        "same-commits",
        "more-shared-commits",
        "open-before-solved",
        "lowest-number",
        "seen-by-the-history",
        "commits-before-line",
        "shared-before-line",
        "line-only-in-the-first-commit",
        "line-before-state",
    ],
)
def test_the_stored_leak_that_looks_most_like_the_one_seen(
    seen: GitleaksIdentity, stored: list[tuple[GitleaksIdentity, bool]], chosen: int
) -> None:
    observed = [Observation(seen, None, Attributes())]

    [match] = pair(observed, [Stored(identity, is_open) for identity, is_open in stored])

    assert match.stored == (chosen,)


def test_thousands_of_leaks_of_one_commit_are_paired_and_numbered_at_once() -> None:
    count = 10_000
    seen = [Observation(leak("1", line=line), None, Attributes()) for line in range(count)]
    stored = [Stored(leak("1", number=n + 1, line=n), True) for n in range(count)]

    assert [match.stored for match in pair(seen, stored)] == [(n,) for n in range(count)]
    used: set[FindingKey] = set()
    lowest: Numbers = {}
    for _ in range(count):
        used.add(key_of(with_free_key(leak("1"), used.__contains__, lowest)))
    assert len(used) == count


def test_the_commits_of_a_leak_accumulate() -> None:
    found = accumulate(leak("1", "2"), leak("1", "3"))

    assert found == replace(leak("1", "2"), commits=frozenset({"1", "2", "3"}))
