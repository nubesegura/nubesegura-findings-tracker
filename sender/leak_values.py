"""Reads the value of a row of gitleaks from the content of the repository (design 4.6). A value stays in memory."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from findings_tracker.domain.report import FailureReason
from sender.evidence import ScanFailed

_REDACTED = "REDACTED"
_EDGES = re.compile(r"^[^0-9A-Za-z]+|[^0-9A-Za-z]+$")


@dataclass(frozen=True)
class Value:
    text: str = field(repr=False)
    # Lines from the first line of the row to the first line of the value.
    lines_down: int = field(compare=False)
    # A rule of the name alone, as for a `.p12`: the value is the path and the content of the file.
    path: bool = False


def read_value(content: str, row: Mapping[str, Any]) -> Value:
    """The secret of the row, the same text wherever gitleaks finds it.

    A column of gitleaks is exact on the first line of the text that it read and one more on any other line, so one
    character more is taken on each side. The redacted match tells what surrounds the secret, and the punctuation at
    the edges is dropped.
    """
    lines = content.split("\n")
    first, last, end_column = row["StartLine"], row["EndLine"], row["EndColumn"]
    # A match that ends with its newline, as a decoded one, has its last line read whole: gitleaks says column 1 of
    # the next line, or column 0 and no true end line when it counts no next one.
    if end_column == 0:
        last, end_column = min(first + row["Match"].count("\n"), len(lines)), None
    elif end_column == 1 and last > first:
        last, end_column = last - 1, None
    if not 1 <= first <= last <= len(lines):
        raise ScanFailed(FailureReason.VALUE_UNREADABLE)
    block = lines[first - 1 : last]
    block[-1] = block[-1][:end_column]
    block[0] = block[0][max(row["StartColumn"] - 2, 0) :]
    span = "\n".join(block)
    start, end = 0, len(span)
    before, marked, rest = row["Match"].partition(_REDACTED)
    after = rest.rpartition(_REDACTED)[2]
    if marked and before in span and after in span:
        start, end = span.find(before) + len(before), span.rfind(after) if after else end
    value = _EDGES.sub("", span[start:end])
    if not value:
        raise ScanFailed(FailureReason.VALUE_UNREADABLE)
    return Value(value, span.count("\n", 0, span.find(value, start)))


def lines_with(content: str, value: str) -> list[int]:
    """The line of each copy of the value."""
    return [content.count("\n", 0, found.start()) + 1 for found in re.finditer(re.escape(value), content)]
