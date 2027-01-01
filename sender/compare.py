"""What of a scan is covered and what stops (design 3.3):
`python -I compare.py --report R.json [--answer A.json] --branch B`.

It prints one JSON line for each finding and a last one with the totals, and ends with 0 (nothing open), 1 (open
findings) or 2 (the scan is not complete: never a pass). Only an entry that is understood whole can cover a finding.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "backend"))
from findings_tracker.adapters.tools import read_scan
from findings_tracker.domain.coverage import (
    CheckovMark,
    Entry,
    GitleaksMark,
    Match,
    PipAuditMark,
    Result,
    covering,
    match_of,
    values_of,
)
from findings_tracker.domain.identity import (
    CheckovIdentity,
    EcrIdentity,
    GitleaksIdentity,
    Identity,
    PipAuditIdentity,
    pair,
)
from findings_tracker.domain.report import (
    FailureReason,
    Report,
    ReportError,
    Tool,
    load_json,
    parse_report,
)

VERSION = 1
MAX_ANSWER_AGE = timedelta(hours=2)
# How far the clock of the portal can be ahead of the one of the runner.
CLOCK_SKEW = timedelta(minutes=5)
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


class Word(StrEnum):
    """Whether the exceptions took part in a comparison, and if not, why."""

    USED = "used"
    NO_ANSWER = "no_answer"
    NO_TOKEN = "no_token"  # noqa: S105 - a word of the output
    REFUSED = "refused"
    OLD_ANSWER = "old_answer"


@dataclass(frozen=True)
class Answer:
    word: Word
    entries: tuple[Entry, ...] = ()
    # Entries that were not understood.
    unknown: int = 0
    # The accepted answer with only what was understood, which is all that goes from the job that asks to the scan.
    content: Mapping[str, object] | None = None

    def handed(self) -> str:
        return json.dumps(self.content or {"exceptions": self.word.value}, separators=(",", ":"))


def _entry(value: Any, repository_id: int) -> Entry | None:
    try:
        result, match, until = Result(value["result"]), value["match"], value["until"]
        if not isinstance(match, dict):
            return None
        last_day = None
        if until is not None:
            if not _DAY.fullmatch(until):
                return None
            last_day = date.fromisoformat(until)
        elif result is Result.ACCEPTED:
            return None
        return Entry(repository_id, result, match_of(result, match), last_day)
    except KeyError, TypeError, ValueError, OverflowError:
        return None


def _public(entry: Entry | None) -> dict[str, object]:
    if entry is None:
        return {}
    until = entry.last_day.isoformat() if entry.last_day else None
    return {"result": entry.result.value, "until": until, "match": values_of(entry.match)}


def read_answer(data: bytes | None, tool: Tool, repository_id: int, now: datetime) -> Answer:
    """The answer of `GET /v1/exceptions` (design 3.2), or what the job that asked handed over."""
    try:
        loaded: Any = load_json(data or b"")
        if set(loaded) == {"exceptions"}:
            word = Word(loaded["exceptions"])
            return Answer(Word.NO_ANSWER if word is Word.USED else word)
        version, repository = loaded["version"], loaded["repository_id"]
        if type(version) is not int or version != VERSION or type(repository) is not int:
            return Answer(Word.NO_ANSWER)
        if repository != repository_id or loaded["tool"] != tool.value or not isinstance(loaded["entries"], list):
            return Answer(Word.NO_ANSWER)
        generated = datetime.fromisoformat(loaded["generated_at"])
        # A date without a zone raises here.
        if not -CLOCK_SKEW <= now - generated <= MAX_ANSWER_AGE:
            return Answer(Word.OLD_ANSWER)
    except KeyError, TypeError, ValueError:
        return Answer(Word.NO_ANSWER)
    entries = [_entry(each, repository_id) for each in loaded["entries"]]
    content = {"version": VERSION, "generated_at": generated.isoformat(), "repository_id": repository_id}
    content |= {"tool": tool.value, "entries": [_public(each) for each in entries]}
    understood = tuple(each for each in entries if each)
    return Answer(Word.USED, understood, len(entries) - len(understood), content)


type Reader = Callable[[bytes | None, Tool, int, datetime], Answer]


def _mark(identity: Identity) -> Match:
    """The mark that names this finding, still without the number of results at its place."""
    match identity:
        case CheckovIdentity():
            return CheckovMark(identity.rule, identity.file, identity.resource, 0)
        case PipAuditIdentity():
            return PipAuditMark(identity.file, identity.package, identity.identifiers)
        case GitleaksIdentity():
            return GitleaksMark(identity.rule, identity.file, identity.first_commit, identity.origin_line, 0)
        case EcrIdentity():
            raise ValueError("images have no marks")


def compare(
    report: Report, answer: Answer, branch: str, repository_id: int, today: date
) -> tuple[str, str, list[dict[str, object]]]:
    """Whether the scan is complete (`ok`, `partial`, `failed`), why it is not, and one line for each finding."""
    scan = read_scan(report, frozenset())
    if scan.failure:
        return "failed", _failure(scan.failure), []
    # Joined as the portal joins them: the aliases of one vulnerability are one finding.
    observed = [match.observation for match in pair(scan.observations, [])]
    identities = [each.identity for each in observed]
    covers = covering(answer.entries, identities, repository_id=repository_id, branch=branch, today=today)
    marks = [_mark(identity) for identity in identities]
    places = Counter(marks)
    lines: list[dict[str, object]] = []
    for observation, mark, cover in zip(observed, marks, covers, strict=True):
        named = replace(mark, count=places[mark]) if isinstance(mark, CheckovMark | GitleaksMark) else mark
        finding = {"version": VERSION, "repository_id": repository_id, "tool": report["tool"]} | values_of(named)
        if isinstance(mark, PipAuditMark):
            finding["versions"] = list(observation.attributes.versions)
        result = cover.result.value if cover else "open"
        until = cover.last_day.isoformat() if cover and cover.last_day else None
        lines.append({"result": result, "until": until, "finding": finding})
    # A requirements file that nobody audited. What Checkov leaves out is only counted.
    if report["tool"] == "pip-audit" and report["result"] == "ok" and report["not_scanned"]:
        files = ", ".join(map(_safe, report["not_scanned"]))
        return "partial", f"requirements files without hashes were not audited: {files}.", lines
    return "ok", "", lines


def _failure(reason: FailureReason) -> str:
    if reason is FailureReason.EMPTY_SCOPE:
        return f"there was nothing to look at ({reason})."
    return f"the scan failed ({reason})."


def _safe(text: str) -> str:
    """A text of the repository inside a message: one ASCII line that the runner cannot read as a command."""
    return json.dumps(text)[1:-1].replace("%", "%25").replace("##[", "#\\u0023[")


def _print(value: object) -> None:
    # ASCII, one line that starts with `{`; the runner also reads `##[` in the middle of a line as a command.
    print(json.dumps(value).replace("##[", "#\\u0023["))


def run(
    data: bytes, reader: Reader, given: bytes | None, branch: str, environ: Mapping[str, str], now: datetime
) -> int:
    """Compare the report `data` with the answer that `reader` makes of `given`, print and return the exit code."""
    repository_id = int(environ["GITHUB_REPOSITORY_ID"])
    if not branch:
        raise ValueError("no branch")
    loaded: Any = load_json(data)
    tool = Tool(loaded["tool"])
    answer = reader(given, tool, repository_id, now)
    try:
        scan, reason, lines = compare(parse_report(data, tool), answer, branch, repository_id, now.date())
    except ReportError as error:
        # For example, more findings than a report can hold.
        scan, reason, lines, loaded = "failed", _failure(error.reason), [], {}
    totals = Counter(line["result"] for line in lines)
    if answer.word is not Word.USED:
        print(f"::warning::The exceptions could not be read ({answer.word}). The scan went on without them.")
    if answer.unknown:
        print(f"::warning::{answer.unknown} exceptions were not understood and cover nothing.")
    if scan != "ok":
        print(f"::error::The scan is not complete: {reason}")
    if tool is Tool.PIP_AUDIT and loaded.get("not_evaluated"):
        skipped = ", ".join(f"{_safe(each['name'])} ({_safe(each['file'])})" for each in loaded["not_evaluated"])
        print(f"::warning::Packages not evaluated, so not audited: {skipped}.")
    if totals["open"]:
        print(f"::error::{totals['open']} findings are not accepted.")
    for line in lines:
        _print(line)
    summary: dict[str, object] = {"version": VERSION, "tool": tool.value, "scan": scan, "exceptions": answer.word}
    summary |= {name: totals[name] for name in ("open", *(result.value for result in Result))}
    for name in ("not_evaluated", "not_scanned"):
        summary[name] = len(loaded.get(name, []))
    _print(summary)
    return 2 if scan != "ok" else int(bool(totals["open"]))


def main(argv: list[str], environ: Mapping[str, str]) -> int:
    try:
        parser = argparse.ArgumentParser(allow_abbrev=False, exit_on_error=False)
        parser.add_argument("--report", type=Path, required=True)
        parser.add_argument("--answer", type=Path)
        parser.add_argument("--branch", required=True)
        arguments = parser.parse_args(argv)
        given = arguments.answer.read_bytes() if arguments.answer and arguments.answer.is_file() else None
        data = arguments.report.read_bytes()
        return run(data, read_answer, given, arguments.branch, environ, datetime.now(UTC))
    except Exception:
        # No detail: the text of an exception can carry a part of the report.
        print("::error::The comparison did not run.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], os.environ))
