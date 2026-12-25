"""Entrypoint of the automatic cut of the site."""

import os

from services.cutoff.app import build

_app = build(os.environ)


def lambda_handler(event: object, context: object) -> None:
    _app(event)
