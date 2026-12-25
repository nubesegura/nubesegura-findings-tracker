"""The automatic cut of the site (design 11.1): when the alarm of downloads fires, the site disables itself."""

from enum import StrEnum
from typing import Protocol


class CutFailedError(Exception):
    """The invocation must fail, so that it is retried and then reported. It carries only the code of the failure."""


class Distribution(Protocol):
    def disable(self) -> bool:
        """`False` when it was disabled already. Raise CutFailedError when it cannot be read or changed."""


class Notice(Protocol):
    def site_disabled(self) -> None:
        """Tell the owner. Raise CutFailedError when the message is not accepted."""


class Cut(StrEnum):
    IGNORED = "ignored"
    ALREADY_DISABLED = "already_disabled"
    DISABLED = "disabled"


class CutSite:
    def __init__(self, alarm_arn: str, distribution: Distribution, notice: Notice) -> None:
        self._alarm_arn = alarm_arn
        self._distribution = distribution
        self._notice = notice

    def __call__(self, alarm_arn: object, state: object) -> Cut:
        """Only this alarm, and only when it is in ALARM."""
        if alarm_arn != self._alarm_arn or state != "ALARM":
            return Cut.IGNORED
        if not self._distribution.disable():
            return Cut.ALREADY_DISABLED
        self._notice.site_disabled()
        return Cut.DISABLED
