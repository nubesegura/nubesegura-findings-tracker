"""No test of the backend reaches the public vulnerability database: a connection that nobody faked fails."""

import pytest

from findings_tracker.adapters import osv


def _no_network(*args: object, **kwargs: object) -> None:
    raise OSError("no network in tests")


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osv, "HTTPSConnection", _no_network)
