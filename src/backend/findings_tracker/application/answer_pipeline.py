"""The exceptions of the repository that asks (design 3.2, criteria 5.1 to 5.4).

The repository comes only from the token. A refused asker raises `ClaimError` before anything else is looked at.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from findings_tracker.domain.claims import Asker, authorize_question
from findings_tracker.domain.exception_record import ExceptionRecord
from findings_tracker.domain.registry import Registry
from findings_tracker.domain.report import TOOL_PARAMETER, Tool


class BadQuestionError(Exception):
    """A missing or unknown tool, or a parameter that the question does not have."""


class Exceptions(Protocol):
    def of_repository(self, repository_id: int) -> Sequence[ExceptionRecord]:
        """Raise StoreUnavailableError when they cannot be read."""


@dataclass(frozen=True)
class Answer:
    asker: Asker
    tool: Tool
    at: datetime
    # In force and of the asker, only.
    entries: Sequence[ExceptionRecord]


class AnswerPipeline:
    def __init__(self, registry: Registry, exceptions: Exceptions, clock: Callable[[], datetime]) -> None:
        """`clock` gives the current time in UTC."""
        self._registry = registry
        self._exceptions = exceptions
        self._clock = clock

    def __call__(self, claims: Mapping[str, object], parameters: Mapping[str, object]) -> Answer:
        now = self._clock()
        asker = authorize_question(claims, self._registry, now.date())
        name = parameters.get(TOOL_PARAMETER)
        tool = next((each for each in Tool if each.value == name), None)
        if tool is None or tool is Tool.ECR or set(parameters) != {TOOL_PARAMETER}:
            raise BadQuestionError
        # The repository is checked again, whatever the store gives.
        entries = [
            record
            for record in self._exceptions.of_repository(asker.repository_id)
            if record.repository_id == asker.repository_id and record.tool is tool and record.entry.in_force(now.date())
        ]
        return Answer(asker, tool, now, entries)
