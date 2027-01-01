"""Entrypoint of the function of the findings, the scans, the reading of exceptions and the Security Hub routes."""

import os
from typing import Any

from services.findings.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
