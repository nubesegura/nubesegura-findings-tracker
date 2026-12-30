"""Reception: what is stored for an accepted sender, and that nothing is stored for the others."""

import gzip
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from findings_tracker.application.receive import Outcome, Receipt, Receive
from findings_tracker.domain.claims import ClaimError
from findings_tracker.domain.registry import load_registry
from findings_tracker.domain.report import MAX_COMPRESSED_BYTES, MAX_OPEN_BYTES, FailureReason, ReportError

ROOT = Path(__file__).parents[2]
NOW = datetime(2030, 1, 15, 12, 30, tzinfo=UTC)
WORKFLOW = ".github/workflows/findings-report.yml"
KEY = "reports/11/gitleaks/0001-0000000005-0001.json.gz"
CLAIMS = {
    "repository_owner_id": "7",
    "repository_id": "11",
    "ref": "refs/heads/main",
    "ref_type": "branch",
    "aud": "nubesegura-findings-tracker",
    "event_name": "push",
    "workflow_ref": f"sample-owner/sample-repo/{WORKFLOW}@refs/heads/main",
    "sha": "a" * 40,
    "run_id": "900",
    "run_number": "5",
    "run_attempt": "1",
}
LIST = {
    "repository_owner_id": 7,
    "repositories": [
        {
            "repository_id": 11,
            "visibility": "public",
            "name": "sample-repo",
            "branch": "main",
            "epoch": 1,
            "workflows": {"gitleaks": WORKFLOW},
        }
    ],
}


class MemoryStore:
    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, Mapping[str, str]]] = {}

    def create(self, key: str, body: bytes, metadata: Mapping[str, str]) -> bool:
        if key in self.objects:
            return False
        self.objects[key] = (body, metadata)
        return True


def sample(state: str = "appeared") -> bytes:
    return (ROOT / f"samples/gitleaks/{state}.json").read_bytes()


def receive(store: MemoryStore, body: bytes, claims: Mapping[str, object] = CLAIMS) -> Receipt:
    use_case = Receive(load_registry(json.dumps(LIST).encode()), store, lambda: NOW)
    return use_case(claims, "gitleaks", lambda: body)


def stored(store: MemoryStore) -> Any:
    return json.loads(gzip.decompress(store.objects[KEY][0]))


@pytest.mark.parametrize("state", ["appeared", "failed"])
def test_a_good_report_is_stored_with_the_data_of_the_token(state: str) -> None:
    store = MemoryStore()

    receipt = receive(store, gzip.compress(sample(state)))

    assert (receipt.outcome, receipt.reason) == (Outcome.RECEIVED, None)
    assert stored(store) == json.loads(sample(state))
    assert store.objects[KEY][1] == {"commit": "a" * 40, "run-id": "900", "received-at": "2030-01-15T12:30:00+00:00"}


def test_the_same_run_enters_once() -> None:
    store = MemoryStore()
    receive(store, gzip.compress(sample()))

    receipt = receive(store, gzip.compress(sample("solved")))

    assert receipt.outcome == Outcome.ALREADY_RECEIVED
    assert stored(store) == json.loads(sample())


def test_nothing_of_the_gzip_header_is_stored() -> None:
    plain = gzip.compress(sample())
    named = plain[:3] + b"\x08" + plain[4:10] + b"planted-name\x00" + plain[10:]
    store = MemoryStore()

    receive(store, named)

    assert b"planted-name" not in store.objects[KEY][0]


def bomb() -> bytes:
    return gzip.compress(b" " * (MAX_OPEN_BYTES + 1))


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"", FailureReason.BAD_GZIP),
        (b"not gzip", FailureReason.BAD_GZIP),
        (gzip.compress(sample())[:-4], FailureReason.BAD_GZIP),
        (gzip.compress(sample()) + b"more", FailureReason.BAD_GZIP),
        (bytes(MAX_COMPRESSED_BYTES + 1), FailureReason.TOO_LARGE),
        (bomb(), FailureReason.TOO_LARGE),
        (
            gzip.compress(
                b'{"schema_version":1,"tool":"gitleaks","tool_version":"1","result":"ok",'
                b'"targets":{"commits":1,"files":1},"findings":[],"exclusions":[' + b"0," * 20_000 + b"0]}"
            ),
            FailureReason.TOO_LARGE,
        ),
        (gzip.compress(b"{"), FailureReason.BAD_JSON),
        (gzip.compress(sample().replace(b'"rule_id"', b'"Secret"')), FailureReason.BAD_SCHEMA),
        (gzip.compress(sample().replace(b'"gitleaks"', b'"checkov"')), FailureReason.UNSUPPORTED_TOOL),
        (gzip.compress(sample().replace(b"sample-rule", b"AKIA" + b"A" * 16)), FailureReason.UNREDACTED_VALUE),
    ],
)
def test_bad_content_leaves_a_failed_mark_without_any_of_it(body: bytes, reason: FailureReason) -> None:
    store = MemoryStore()

    receipt = receive(store, body)

    assert (receipt.outcome, receipt.reason) == (Outcome.REFUSED, reason)
    assert stored(store) == {"schema_version": 1, "tool": "gitleaks", "result": "failed", "reason": reason.value}


def test_a_body_that_cannot_be_read_also_leaves_the_mark() -> None:
    def unreadable() -> bytes:
        raise ReportError(FailureReason.BAD_GZIP)

    store = MemoryStore()
    use_case = Receive(load_registry(json.dumps(LIST).encode()), store, lambda: NOW)

    assert use_case(CLAIMS, "gitleaks", unreadable).reason == FailureReason.BAD_GZIP
    assert stored(store)["reason"] == "bad_gzip"


def test_a_refused_sender_stores_nothing_and_its_body_is_not_read() -> None:
    def never() -> bytes:
        raise AssertionError("the body was read")

    store = MemoryStore()
    use_case = Receive(load_registry(json.dumps(LIST).encode()), store, lambda: NOW)

    with pytest.raises(ClaimError):
        use_case(CLAIMS | {"event_name": "pull_request_target"}, "gitleaks", never)

    assert store.objects == {}
