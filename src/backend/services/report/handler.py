"""Entrypoint of the function of `GET /api/scans/{repository_id}/{tool}/{order}/report`."""

import os
from typing import Any

from services.report.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
