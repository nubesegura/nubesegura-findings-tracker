"""The client of the public vulnerability database, over a fake connection."""

import io
import json
import time
from typing import Any

import pytest

from findings_tracker.adapters import osv
from findings_tracker.application.severity import Advisory, SourceError
from findings_tracker.domain.report import Severity


class Connection:
    """One HTTPS connection that answers `status` and `body`, after `delay` seconds."""

    def __init__(self, status: int = 200, body: object = None, delay: float = 0) -> None:
        self.status, self.delay = status, delay
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.opened: list[tuple[str, float]] = []
        self.sent: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, host: str, timeout: float) -> Connection:
        self.opened.append((host, timeout))
        return self

    def request(self, method: str, url: str, headers: dict[str, str]) -> None:
        self.sent.append((method, url, headers))

    def getresponse(self) -> Any:
        time.sleep(self.delay)
        response = io.BytesIO(self.body)
        response.status = self.status  # type: ignore[attr-defined]
        return response

    def close(self) -> None:
        pass


def use(monkeypatch: pytest.MonkeyPatch, connection: Connection) -> Connection:
    monkeypatch.setattr(osv, "HTTPSConnection", connection)
    return connection


def test_only_the_identifier_goes_to_the_fixed_host(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2000-1"],
        "database_specific": {"severity": "MODERATE"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }
    connection = use(monkeypatch, Connection(body=body))
    assert osv.OsvSource().advisory("GHSA-aaaa-bbbb-cccc") == Advisory(Severity.MEDIUM, 9.8, ("CVE-2000-1",))
    assert connection.opened == [("api.osv.dev", 3)]
    assert connection.sent == [("GET", "/v1/vulns/GHSA-aaaa-bbbb-cccc", {"Accept": "application/json"})]


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVSS:3.0/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N", 2.3),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N", None),
    ],
)
def test_the_score_of_a_cvss_3_vector(monkeypatch: pytest.MonkeyPatch, vector: str, score: float | None) -> None:
    # A label outside a GitHub advisory is not the one of the design.
    body = {"database_specific": {"severity": "HIGH"}, "severity": [{"type": "CVSS_V3", "score": vector}]}
    use(monkeypatch, Connection(body=body))
    assert osv.OsvSource().advisory("PYSEC-2000-1") == Advisory(None, score, ())


def test_an_unknown_identifier_is_an_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Connection(404, {}))
    assert osv.OsvSource().advisory("CVE-2000-1") is None


@pytest.mark.parametrize(
    "connection",
    [Connection(500, {}), Connection(302, {}), Connection(body=b"{"), Connection(body=[1])],
    ids=["error", "redirect", "not-json", "not-a-record"],
)
def test_any_other_answer_is_a_failure(monkeypatch: pytest.MonkeyPatch, connection: Connection) -> None:
    use(monkeypatch, connection)
    with pytest.raises(SourceError):
        osv.OsvSource().advisory("CVE-2000-1")


def test_a_network_error_a_large_answer_and_a_slow_one_are_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    # The connection of `conftest.py` fails to open.
    with pytest.raises(SourceError):
        osv.OsvSource().advisory("CVE-2000-1")
    # A valid record, so that only its size can refuse it.
    largest = b"{}" + b" " * (osv.MAX_RESPONSE_BYTES - 2)
    use(monkeypatch, Connection(body=largest))
    assert osv.OsvSource().advisory("CVE-2000-1") == Advisory(None, None, ())
    use(monkeypatch, Connection(body=largest + b" "))
    with pytest.raises(SourceError):
        osv.OsvSource().advisory("CVE-2000-1")
    use(monkeypatch, Connection(body={}, delay=2))
    started = time.monotonic()
    with pytest.raises(SourceError):
        osv.OsvSource(timeout_seconds=0.1).advisory("CVE-2000-1")
    assert time.monotonic() - started < 1


def test_without_a_record_score_the_highest_one_of_its_python_packages_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    def package(ecosystem: str, vector: str) -> dict[str, object]:
        return {"package": {"ecosystem": ecosystem}, "severity": [{"type": "CVSS_V3", "score": vector}]}

    low = "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N"
    medium = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"
    critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    body = {"affected": [package("PyPI", low), package("npm", critical), package("PyPI", medium)]}
    use(monkeypatch, Connection(body=body))
    assert osv.OsvSource().advisory("PYSEC-2000-1") == Advisory(None, 5.3, ())
