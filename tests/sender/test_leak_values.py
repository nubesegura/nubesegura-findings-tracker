"""The value and the exclusions of a row of gitleaks, without the program."""

import pytest
from sender.evidence import ScanFailed
from sender.leak_exclusions import apply_exclusions, read_exclusions
from sender.leak_values import lines_with, read_value

VALUE = "fake" + "Value123"
A = "a" * 40


def row(line: int, start: int, end: int, match: str = "REDACTED", last: int = 0) -> dict[str, object]:
    return {"StartLine": line, "EndLine": last or line, "StartColumn": start, "EndColumn": end, "Match": match}


@pytest.mark.parametrize(
    ("content", "found"),
    [
        # A column is exact on the first line that gitleaks read, and one more on any other line.
        (f'key = "{VALUE}"\n', row(1, 1, 16 + len(VALUE) - 8, 'key = "REDACTED"')),
        (f'\nkey = "{VALUE}"\n', row(2, 2, 16 + len(VALUE) - 7, 'key = "REDACTED"')),
        (f"  {VALUE};\n", row(1, 3, 2 + len(VALUE))),
        (f"\n  {VALUE};\n", row(2, 4, 3 + len(VALUE))),
    ],
)
def test_the_value_is_the_same_whatever_the_column_says(content: str, found: dict[str, object]) -> None:
    assert read_value(content, found).text == VALUE


@pytest.mark.parametrize(
    ("content", "found"),
    [
        # A match that ends with its newline, as gitleaks tells a decoded one.
        (f"a: 1\npassword: {VALUE}\n", row(2, 2, 0, "password: REDACTED")),
        (f"a: 1\npassword: {VALUE}\nnext: 1", row(2, 2, 0, "password: REDACTED")),
        (f"a: 1\npassword: {VALUE}\nnext: 1\n", row(2, 2, 1, "password: REDACTED", last=3)),
        (f"password:\n{VALUE}\n", row(1, 1, 0, "password:\nREDACTED")),
        # A decoded match can have more lines than the file.
        (f"{VALUE}\n", row(1, 1, 0, "REDACTED\nx\ny")),
    ],
)
def test_a_match_without_an_end_column_gives_the_same_value(content: str, found: dict[str, object]) -> None:
    assert read_value(content, found).text == VALUE


def test_column_one_on_the_first_line_of_a_row_drops_no_line() -> None:
    assert read_value(f"{VALUE}\n", row(1, 1, 1)).text == VALUE[0]


@pytest.mark.parametrize("found", [row(3, 1, 4), row(0, 1, 4), row(1, 1, 3)])
def test_a_row_without_a_readable_value_fails_the_scan(found: dict[str, object]) -> None:
    with pytest.raises(ScanFailed):
        read_value("--;\n", found)


def test_the_value_never_shows_in_its_text_form() -> None:
    assert VALUE not in repr(read_value(f"{VALUE}\n", row(1, 1, len(VALUE))))
    assert lines_with(f"{VALUE}\nx\n{VALUE} {VALUE}\n", VALUE) == [1, 3, 3]


def test_only_a_line_with_a_commit_excludes_and_only_its_own_row() -> None:
    text = f"# note\nkey.pem:private-key:1\n{A}:key.pem:private-key:1\n{A}:../x:rule:1\n{A}:k:rule:x\n"
    exclusions = read_exclusions(text)
    assert exclusions == [{"commit": A, "file": "key.pem", "rule_id": "private-key", "line": 1}]
    common = {"rule_id": "private-key", "file": "key.pem", "line": 1, "commit": A, "first_commit": A, "value": 1}
    other = common | {"line": 2, "value": 2, "scan": "files"}
    rows = [common | {"scan": "history"}, common | {"commit": "b" * 40, "scan": "files"}, other]
    assert apply_exclusions(rows, exclusions) == [other]  # type: ignore[arg-type]
