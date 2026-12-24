"""Entrypoint of the reception function."""

import os
from typing import Any

from services.ingest.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
