"""Entrypoint of the function of `GET /api/findings`, `/api/findings/{id}` and `/api/scans`."""

import os
from typing import Any

from services.findings.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
