"""Entrypoint of the Security Hub reader function."""

import os
from typing import Protocol

from services.sechub.app import build

_app = build(os.environ)


class Context(Protocol):
    def get_remaining_time_in_millis(self) -> int: ...


def lambda_handler(event: object, context: Context) -> None:
    _app(context.get_remaining_time_in_millis)
