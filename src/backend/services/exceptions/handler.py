"""Entrypoint of the function of the `POST` routes of `/api/exceptions` and `/api/marks`."""

import os
from typing import Any

from services.exceptions.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event, context)
