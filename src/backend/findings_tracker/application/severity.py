"""The severity of the vulnerabilities (design 5): what is asked to the public database, when, and in what order.

Only public identifiers go out. The asking is bounded in time and never raises: a vulnerability without an answer stays
pending, a later report asks again, and each stream applies the answer kept to its own findings in its next scan.
"""

import random
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from findings_tracker.domain.report import Severity

ANSWER_LIFETIME = timedelta(days=30)
# Pending and old answers asked by one report; the vulnerabilities that are new in it have no such limit.
MAX_PENDING = 10
# What one report may spend on severities (questions and readings of the table), well inside the time limit of the
# function; and, after this long since the report started, nothing more is done for them.
TIME_BUDGET_SECONDS = 30
REPORT_DEADLINE_SECONDS = 60
# Open vulnerabilities without severity that one report lists, and how many of them it looks up.
MAX_CANDIDATES_LISTED = 2000
MAX_CANDIDATES_READ = 200
# After this many failures in a row the database is not asked again by this report.
MAX_FAILURES = 3
# What joining the identifiers of a report with the stored ones may look at; past it, the rest are asked by their own.
MAX_JOINED_IDENTIFIERS = 1_000_000

_GHSA = "GHSA-"
_PUBLIC_IDENTIFIER = re.compile(r"GHSA(-[0-9a-z]{4}){3}|(CVE|PYSEC|OSV|MAL)-[0-9]{4}-[0-9]{1,10}")
_PREFERENCE = (_GHSA, "PYSEC-", "CVE-")
# The lowest CVSS 3 score of each band.
_BANDS = ((9.0, Severity.CRITICAL), (7.0, Severity.HIGH), (4.0, Severity.MEDIUM), (0.1, Severity.LOW))


class SourceError(Exception):
    """The database did not give a usable answer in time."""


@dataclass(frozen=True)
class Advisory:
    """What the database says about one identifier."""

    # The label of a GitHub advisory.
    label: Severity | None
    # The CVSS 3 base score.
    score: float | None
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class Answer:
    """What is kept of a question; no severity means that the database has none."""

    severity: Severity | None
    asked_at: datetime


class Source(Protocol):
    def advisory(self, identifier: str) -> Advisory | None:
        """`None` when the database does not know the identifier. Raises `SourceError`."""


class Answers(Protocol):
    def answer(self, identifier: str) -> Answer | None: ...

    def keep(self, identifier: str, answer: Answer) -> None: ...

    def open_without_severity(self) -> Iterator[frozenset[str]]:
        """The identifiers of every open vulnerability without severity, of all the streams."""


def _public(identifiers: Iterable[str]) -> list[str]:
    """Those that may go out, the one to ask first: a GitHub advisory brings the label."""
    found = [each for each in identifiers if _PUBLIC_IDENTIFIER.fullmatch(each)]
    return sorted(found, key=lambda each: (next((n for n, p in enumerate(_PREFERENCE) if each.startswith(p)), 3), each))


def _band(score: float) -> Severity | None:
    return next((severity for lowest, severity in _BANDS if score >= lowest), None)


def _severity_of(source: Source, identifier: str) -> tuple[Severity | None, SourceError | None]:
    """The label of the advisory, or of its GitHub alias; then the CVSS 3 score of either; then none.

    When the alias fails, the score of the first record still counts, and the failure comes back with it.
    """
    record = source.advisory(identifier)
    if record is None:
        return None, None
    records = [record]
    failure = None
    if record.label is None:
        aliases = (each for each in _public(record.aliases) if each.startswith(_GHSA) and each != identifier)
        alias = next(aliases, None)
        try:
            other = source.advisory(alias) if alias else None
        except SourceError as error:
            if record.score is None:
                raise
            other, failure = None, error
        records += [other] if other else []
    label = next((each.label for each in records if each.label), None)
    if label:
        return label, failure
    score = next((each.score for each in records if each.score is not None), None)
    return None if score is None else _band(score), failure


def _type_of(error: Exception) -> str:
    """Only the types, never a message: it can quote a resource."""
    cause = error.__cause__
    return type(error).__name__ + (f":{type(cause).__name__}" if cause else "")


def _merged(observed: Sequence[frozenset[str]], stored: Sequence[tuple[frozenset[str], bool]]) -> list[frozenset[str]]:
    """The vulnerabilities that are or stay open, each with every identifier by which it is known."""
    groups = dict.fromkeys(identifiers for identifiers, is_open in stored if is_open)
    # Equal ones once, and by identifier: many files of a repository can have the same vulnerability.
    known = list(dict.fromkeys(identifiers for identifiers, _ in stored))
    holding: dict[str, list[int]] = {}
    for number, identifiers in enumerate(known):
        for each in identifiers:
            holding.setdefault(each, []).append(number)
    room = MAX_JOINED_IDENTIFIERS
    for identifiers in dict.fromkeys(observed):
        found = [holding[each] for each in identifiers if each in holding]
        room -= sum(map(len, found))
        if room >= 0:
            joined = {number for numbers in found for number in numbers}
            room -= sum(len(known[number]) for number in joined)
        if room >= 0:
            identifiers = identifiers.union(*(known[number] for number in joined))
        groups[identifiers] = None
    return list(groups)


class Severities:
    def __init__(
        self,
        source: Source,
        answers: Answers,
        clock: Callable[[], datetime],
        monotonic: Callable[[], float],
        shuffle: Callable[[list[frozenset[str]]], None] = random.shuffle,
    ) -> None:
        """`shuffle` changes the order of the asking, so that those that always fail do not stay ahead."""
        self.source = source
        self.answers = answers
        self.clock = clock
        self.monotonic = monotonic
        self.shuffle = shuffle

    def start(self) -> Round:
        """The asking of one report, with its own limits."""
        return Round(self)


class Round:
    def __init__(self, severities: Severities) -> None:
        self._severities = severities
        self._kept: dict[str, Answer] = {}
        self._tried: set[str] = set()
        self._started = self._since = severities.monotonic()
        self._spent = 0.0
        self._pending = 0
        self._failures_in_a_row = 0
        # Questions, or uses of the table, that failed, and the types of those errors.
        self.unanswered = 0
        self.errors: set[str] = set()

    def of_scan(
        self, observed: Sequence[frozenset[str]], stored: Sequence[tuple[frozenset[str], bool]]
    ) -> dict[str, Severity]:
        """The answers for the vulnerabilities of one stream: those in the report and those stored, each with whether
        it is open. The new ones are asked first."""
        known = frozenset[str]().union(*(identifiers for identifiers, _ in stored))
        groups = _merged(observed, stored)
        self._severities.shuffle(groups)
        groups.sort(key=lambda each: bool(each & known))
        with self._working():
            for group in groups:
                if self._out_of_time():
                    break
                try:
                    self._answer(_public(group), is_new=not group & known)
                except Exception as error:
                    # The history does not wait for a severity: what is missing is applied by a later scan.
                    self._failed(error)
        return {
            identifier: answer.severity
            for group in groups
            for identifier in group
            if (answer := self._kept.get(identifier)) and answer.severity
        }

    def ask_pending(self) -> None:
        """Ask for open vulnerabilities of any stream that nobody has answered. It only fills the answers kept."""
        with self._working():
            try:
                candidates = self._candidates()
            except Exception as error:
                self._failed(error)
                return
            for group in candidates[:MAX_CANDIDATES_READ]:
                if self._pending >= MAX_PENDING or self._stopped():
                    return
                try:
                    self._ask_unrated(_public(group), self._ask_pending_one)
                except Exception as error:
                    self._failed(error)

    def _candidates(self) -> list[frozenset[str]]:
        found: dict[frozenset[str], None] = {}
        if not self._out_of_time():
            for number, group in enumerate(self._severities.answers.open_without_severity()):
                if number >= MAX_CANDIDATES_LISTED or self._out_of_time():
                    break
                found[group] = None
        candidates = list(found)
        self._severities.shuffle(candidates)
        return candidates

    @contextmanager
    def _working(self) -> Iterator[None]:
        self._since = self._severities.monotonic()
        try:
            yield
        finally:
            self._spent += self._severities.monotonic() - self._since

    def _out_of_time(self) -> bool:
        now = self._severities.monotonic()
        return self._spent + now - self._since >= TIME_BUDGET_SECONDS or now - self._started >= REPORT_DEADLINE_SECONDS

    def _failed(self, error: Exception) -> None:
        self.unanswered += 1
        self.errors.add(_type_of(error))

    def _answer(self, identifiers: list[str], *, is_new: bool) -> None:
        """Fill the answers of one vulnerability: ask while none has a severity, and again when one is old."""
        self._ask_unrated(identifiers, self._ask if is_new else self._ask_pending_one)
        now = self._severities.clock()
        for identifier in identifiers:
            answer = self._kept.get(identifier)
            # What was just asked is not asked again: it is among the tried ones.
            if answer and now - answer.asked_at >= ANSWER_LIFETIME:
                self._ask_pending_one(identifier)

    def _ask_unrated(self, identifiers: list[str], ask: Callable[[str], None]) -> None:
        """While no answer of a vulnerability has a severity, ask its identifiers that have no answer: the database
        can rate an alias of one that it does not rate."""
        unanswered = [each for each in identifiers if not self._read(each)]
        if any(answer.severity for each in identifiers if (answer := self._kept.get(each))):
            return
        for identifier in unanswered:
            if self._stopped():
                return
            ask(identifier)
            if (answer := self._kept.get(identifier)) and answer.severity:
                return

    def _read(self, identifier: str) -> Answer | None:
        if identifier not in self._kept and not self._out_of_time():
            answer = self._severities.answers.answer(identifier)
            if answer:
                self._kept[identifier] = answer
        return self._kept.get(identifier)

    def _stopped(self) -> bool:
        """No more questions: the time is over, or the database seems to be down."""
        return self._failures_in_a_row >= MAX_FAILURES or self._out_of_time()

    def _ask_pending_one(self, identifier: str) -> None:
        if self._pending < MAX_PENDING and identifier not in self._tried:
            self._pending += 1
            self._ask(identifier)

    def _ask(self, identifier: str) -> None:
        if identifier in self._tried or self._stopped():
            return
        self._tried.add(identifier)
        try:
            severity, failure = _severity_of(self._severities.source, identifier)
        except SourceError as error:
            self._failures_in_a_row += 1
            self._failed(error)
            return
        asked_at = self._severities.clock()
        if failure:
            self._failures_in_a_row += 1
            self._failed(failure)
            if identifier in self._kept:
                return
            # Kept as already old, so that the next scan of its stream asks again.
            asked_at -= ANSWER_LIFETIME
        else:
            self._failures_in_a_row = 0
        answer = Answer(severity, asked_at)
        self._kept[identifier] = answer
        self._severities.answers.keep(identifier, answer)
