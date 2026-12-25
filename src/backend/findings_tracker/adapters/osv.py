"""OSV (api.osv.dev), the public vulnerability database (design 5): `GET /v1/vulns/{id}`, without a key.

Only the identifier goes out, to a fixed host, without redirects. The whole request has one limit of time.
"""

import json
import math
import threading
from collections.abc import Mapping
from http.client import HTTPSConnection
from typing import Any
from urllib.parse import quote

from findings_tracker.application.severity import Advisory, SourceError
from findings_tracker.domain.report import Severity

HOST = "api.osv.dev"
TIMEOUT_SECONDS = 3
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_LABELS = {"LOW": Severity.LOW, "MODERATE": Severity.MEDIUM, "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}
# The weights of the CVSS 3.1 base metrics.
_WEIGHTS: Mapping[str, Mapping[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges weigh differently when the scope changes.
_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _base_score(vector: str) -> float | None:
    """The base score of a CVSS 3 vector; `None` when it is not one."""
    metrics = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    try:
        weights = {name: values[metrics[name]] for name, values in _WEIGHTS.items()}
        changed = metrics["S"] == "C"
        privileges = _PRIVILEGES[metrics["S"]][metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    total = min((1.08 if changed else 1) * (impact + exploitability), 10)
    # "Roundup" of the specification: to one decimal, upwards.
    scaled = round(total * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (math.floor(scaled / 10_000) + 1) / 10


def _scores(rows: object) -> list[float]:
    """The CVSS 3 scores of a `severity` list of the OSV schema."""
    found = (
        _base_score(str(row.get("score")))
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict) and row.get("type") == "CVSS_V3"
    )
    return [score for score in found if score is not None]


def _package_scores(affected: object) -> list[float]:
    """A record may rate each package instead of the whole: those of Python packages."""
    return [
        score
        for entry in (affected if isinstance(affected, list) else [])
        if isinstance(entry, dict) and isinstance(package := entry.get("package"), dict)
        if package.get("ecosystem") == "PyPI"
        for score in _scores(entry.get("severity"))
    ]


def _advisory(identifier: str, record: Any) -> Advisory:
    if not isinstance(record, dict):
        raise SourceError
    database = record.get("database_specific")
    label = None
    if identifier.startswith("GHSA-") and isinstance(database, dict):
        label = _LABELS.get(str(database.get("severity")))
    top = _scores(record.get("severity"))
    score = top[0] if top else max(_package_scores(record.get("affected")), default=None)
    aliases = record.get("aliases")
    return Advisory(
        label,
        score,
        tuple(each for each in aliases if isinstance(each, str)) if isinstance(aliases, list) else (),
    )


def _get(identifier: str, timeout: float) -> Advisory | None:
    connection = HTTPSConnection(HOST, timeout=timeout)
    try:
        connection.request("GET", f"/v1/vulns/{quote(identifier, safe='')}", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise SourceError
        body = response.read(MAX_RESPONSE_BYTES + 1)
    finally:
        connection.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise SourceError
    return _advisory(identifier, json.loads(body))


class OsvSource:
    def __init__(self, timeout_seconds: float = TIMEOUT_SECONDS) -> None:
        self._timeout = timeout_seconds

    def advisory(self, identifier: str) -> Advisory | None:
        """The socket limits each step only; the thread bounds the whole request, name resolution included."""
        outcome: list[Advisory | Exception | None] = []

        def ask() -> None:
            try:
                outcome.append(_get(identifier, self._timeout))
            except Exception as error:
                outcome.append(error)

        thread = threading.Thread(target=ask, daemon=True)
        thread.start()
        thread.join(self._timeout)
        if not outcome:
            raise SourceError
        if isinstance(outcome[0], Exception):
            raise SourceError from outcome[0]
        return outcome[0]
