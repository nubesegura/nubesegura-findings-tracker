"""Entrypoint of the processing function."""

import os

from services.process.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> None:
    _app(event)
