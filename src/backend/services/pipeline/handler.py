"""Entrypoint of the function that answers the pipelines."""

import os
from typing import Any

from services.pipeline.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> dict[str, Any]:
    return _app(event)
