"""Entrypoint of the function of `GET /api/state`."""

import os
from typing import Any

from services.state.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
