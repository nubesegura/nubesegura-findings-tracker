"""A change of identity (design 4.7, check C7), with a second version that only the test has."""

import json
from dataclasses import replace
from itertools import count
from typing import Any

import pytest
from tests.backend.test_process import (
    NOW,
    ROOT,
    SAMPLES,
    TABLE,
    Client,
    Cloud,
    app,
    checkov,
    cloud,
    credentials,
    event,
    items,
    put,
    state,
)

from findings_tracker.adapters import history_table
from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.adapters.tools import read_scan
from findings_tracker.application.migrate import IdentityVersionError
from findings_tracker.application.process import Process, Stream
from findings_tracker.application.severity import Severities
from findings_tracker.domain import identity
from findings_tracker.domain.history import Scan
from findings_tracker.domain.identity import CheckovIdentity, EcrIdentity
from findings_tracker.domain.registry import load_registry
from findings_tracker.domain.report import Report, Tool

__all__ = ["cloud", "credentials"]

STREAM = Stream("1482442696", Tool.CHECKOV)


class NoDatabase:
    def advisory(self, identifier: str) -> None:
        return None


def read_lower(report: Report, allow_empty: frozenset[Tool]) -> Scan:
    """A second version of the identities, only of the test."""
    scan = read_scan(report, allow_empty)
    observations = tuple(
        replace(
            each,
            identity=replace(old, resource=old.resource.lower())
            if isinstance(old := each.identity, CheckovIdentity)
            # The other tools: the file in capitals, enough for a different key.
            else old
            if isinstance(old, EcrIdentity)
            else replace(old, file=old.file.upper()),
        )
        for each in scan.observations
    )
    return replace(scan, observations=observations)


def upgraded(cloud: Cloud, monkeypatch: pytest.MonkeyPatch, client: Any = None, new_version: Any = None) -> Process:
    monkeypatch.setattr(identity, "IDENTITY_VERSION", 2)
    history = DynamoHistory(client or cloud.table, TABLE)
    numbers = count(1)
    return Process(
        load_registry((ROOT / "config/repositories.json").read_bytes()),
        S3ReportStore(cloud.s3, "sample-bucket"),
        history,
        new_version or read_lower,
        lambda: f"after-{next(numbers)}",
        Severities(NoDatabase(), history, lambda: NOW, lambda: 0.0),
        older_identities={1: read_scan},
    )


def findings(cloud: Cloud) -> dict[str, dict[str, Any]]:
    """By sort key, the current state of each finding."""
    found = [item for item in items(cloud) if item["SK"]["S"].startswith("K#")]
    return {item["SK"]["S"]: item for item in found}


def lasting(item: dict[str, Any]) -> tuple[Any, ...]:
    """What a change of identity keeps."""
    names = ("finding_id", "status", "opened_at", "opened_commit", "open_since", "solved_at", "last_seen")
    return tuple(json.dumps(item[name]) for name in names)


def events_of(cloud: Cloud) -> list[str]:
    return sorted(json.dumps(item, sort_keys=True) for item in items(cloud) if item["PK"]["S"].startswith("F#"))


def key(cloud: Cloud, run: int, resources: range) -> str:
    return put(cloud, run, checkov(resources))


def prepare(cloud: Cloud, size: int = 1) -> None:
    """Three kinds after two scans: kept open, solved and new in the second."""
    app(cloud)(event(key(cloud, 1, range(2 * size))))
    app(cloud)(event(key(cloud, 2, range(size, 3 * size))))


def test_a_new_identity_keeps_the_identifier_the_dates_and_the_events(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare(cloud)
    before, happened = findings(cloud), events_of(cloud)

    upgraded(cloud, monkeypatch)(key(cloud, 3, range(1, 3)))

    after = findings(cloud)
    replaced = {name: item for name, item in after.items() if "replaced_by" in item}
    current = {name: item for name, item in after.items() if "replaced_by" not in item}
    assert set(replaced) == set(before) and all(name.startswith("K#v2#") for name in current)
    for name, item in replaced.items():
        assert "G1PK" not in item and "G1SK" not in item
        assert lasting(current[item["replaced_by"]["S"]]) == lasting(before[name])
    # Nothing new happened to them, so the events are those of before.
    assert events_of(cloud) == happened
    assert state(cloud)["identity_version"] == {"N": "2"}
    assert state(cloud)["open_by_severity"]["M"] == {"high": {"N": "2"}}
    listed = DynamoHistory(cloud.table, TABLE).read(STREAM).findings
    assert len(listed) == 3


def test_a_solved_finding_of_an_old_report_keeps_its_key_and_comes_back_as_new(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare(cloud)
    app(cloud)(event(key(cloud, 300, range(1, 3))))
    # The report where the solved one was last seen is more than one year old at the next scan.
    upgraded(cloud, monkeypatch)(key(cloud, 400, range(3)))

    after = findings(cloud)
    old = [item for name, item in after.items() if name.startswith("K#v1#") and "replaced_by" not in item]
    assert [item["status"]["S"] for item in old] == ["solved"]
    new = [item["finding_id"]["S"] for name, item in after.items() if name.startswith("K#v2#")]
    assert len(new) == 3 and old[0]["finding_id"]["S"] not in new


@pytest.mark.parametrize("answered", [False, True], ids=["before-the-write", "after-the-write"])
def test_an_interrupted_change_finishes_with_the_retry(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch, answered: bool
) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)
    prepare(cloud, size=4)
    before, happened = findings(cloud), events_of(cloud)
    report = key(cloud, 3, range(4, 12))

    def fail(call: int, send: Any) -> Any:
        if call != 2:
            return send()
        if answered:
            send()
        raise OSError("interrupted")

    with pytest.raises(OSError):
        upgraded(cloud, monkeypatch, Client(cloud.table, fail))(report)
    assert "M" in state(cloud)["pending"]
    upgraded(cloud, monkeypatch)(report)

    after = findings(cloud)
    moved = {name: item for name, item in after.items() if "replaced_by" in item}
    assert set(moved) == set(before)
    assert all(lasting(after[item["replaced_by"]["S"]]) == lasting(before[name]) for name, item in moved.items())
    assert events_of(cloud) == happened
    assert state(cloud)["pending"] == {"NULL": True}


def test_a_half_written_scan_is_finished_with_the_new_identity(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 4)
    app(cloud)(event(key(cloud, 1, range(4))))
    half = key(cloud, 2, range(2, 10))

    def fail(call: int, send: Any) -> Any:
        if call == 2:
            raise OSError("interrupted")
        return send()

    history = DynamoHistory(Client(cloud.table, fail), TABLE)
    numbers = count(1)
    with pytest.raises(OSError):
        Process(
            load_registry((ROOT / "config/repositories.json").read_bytes()),
            S3ReportStore(cloud.s3, "sample-bucket"),
            history,
            read_scan,
            lambda: f"before-{next(numbers)}",
            Severities(NoDatabase(), history, lambda: NOW, lambda: 0.0),
        )(half)

    upgraded(cloud, monkeypatch)(half)

    current = [item for item in findings(cloud).values() if "replaced_by" not in item]
    identifiers = [item["finding_id"]["S"] for item in current]
    assert len(identifiers) == len(set(identifiers)) == 10
    assert sorted(item["status"]["S"] for item in current) == ["open"] * 8 + ["solved"] * 2
    assert state(cloud)["open_by_severity"]["M"] == {"high": {"N": "8"}}


def test_a_late_report_changes_no_identity(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    prepare(cloud)
    before = findings(cloud)
    upgraded(cloud, monkeypatch)(key(cloud, 1, range(2)))
    assert findings(cloud) == before and state(cloud)["identity_version"] == {"N": "1"}


@pytest.mark.parametrize("tool", [Tool.PIP_AUDIT, Tool.GITLEAKS])
def test_the_identities_of_the_other_tools_move_too(cloud: Cloud, monkeypatch: pytest.MonkeyPatch, tool: Tool) -> None:
    report = SAMPLES[tool]
    app(cloud)(event(put(cloud, 1, report, tool)))
    before = {item["finding_id"]["S"] for item in findings(cloud).values()}

    upgraded(cloud, monkeypatch)(put(cloud, 2, report, tool))

    current = [item for item in findings(cloud).values() if "replaced_by" not in item]
    assert {item["finding_id"]["S"] for item in current} == before
    assert [item["status"]["S"] for item in current] == ["open"] * len(before)
    assert all(item["SK"]["S"].startswith("K#v2#") for item in current)


def rows_lost(report: Report, allow_empty: frozenset[Tool]) -> Scan:
    """A second version that does not give one row of each report."""
    scan = read_lower(report, allow_empty)
    return replace(scan, observations=scan.observations[1:])


def rows_joined(report: Report, allow_empty: frozenset[Tool]) -> Scan:
    """A wrong second version: two Checkov findings get the same identity."""
    scan = read_lower(report, allow_empty)
    observations = tuple(
        replace(each, identity=replace(each.identity, resource="same"))
        for each in scan.observations
        if isinstance(each.identity, CheckovIdentity)
    )
    return replace(scan, observations=observations)


@pytest.mark.parametrize(
    ("run", "new_version"),
    [(400, read_lower), (3, rows_lost), (3, rows_joined)],
    ids=["old-report", "other-rows", "joined"],
)
def test_an_open_finding_that_cannot_move_stops_the_stream_before_any_write(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch, run: int, new_version: Any
) -> None:
    prepare(cloud)
    before = items(cloud)

    with pytest.raises(IdentityVersionError):
        upgraded(cloud, monkeypatch, new_version=new_version)(key(cloud, run, range(1, 3)))

    # Nothing closed, nothing opened again: nothing was written at all.
    assert items(cloud) == before


def vulnerabilities(*rows: tuple[str, tuple[str, ...]]) -> dict[str, Any]:
    """A pip-audit report with one row of the same package for each identifier and its aliases."""
    row = SAMPLES[Tool.PIP_AUDIT]["findings"][0]
    found = [row | {"id": identifier, "aliases": list(aliases)} for identifier, aliases in rows]
    return SAMPLES[Tool.PIP_AUDIT] | {"findings": found}


@pytest.mark.parametrize("interrupted", [False, True], ids=["at-once", "interrupted"])
def test_two_findings_that_become_one_keep_both_histories(
    cloud: Cloud, monkeypatch: pytest.MonkeyPatch, interrupted: bool
) -> None:
    monkeypatch.setattr(history_table, "MAX_CHANGE_ACTIONS", 2)
    app(cloud)(event(put(cloud, 1, vulnerabilities(("PYSEC-2000-1", ()), ("PYSEC-2000-2", ())), Tool.PIP_AUDIT)))
    joined = vulnerabilities(("PYSEC-2000-1", ("PYSEC-2000-2",)))
    app(cloud)(event(put(cloud, 2, joined, Tool.PIP_AUDIT)))
    happened = events_of(cloud)
    report = put(cloud, 3, joined, Tool.PIP_AUDIT)

    if interrupted:

        def fail(call: int, send: Any) -> Any:
            if call == 2:
                raise OSError("interrupted")
            return send()

        with pytest.raises(OSError):
            upgraded(cloud, monkeypatch, Client(cloud.table, fail))(report)
    upgraded(cloud, monkeypatch)(report)

    found = findings(cloud)
    (current,) = [name for name in found if name.startswith("K#v2#")]
    assert [item["replaced_by"]["S"] for item in found.values() if "replaced_by" in item] == [current] * 2
    assert found[current]["status"] == {"S": "open"}
    assert events_of(cloud) == happened and len(happened) == 2
    assert state(cloud, Tool.PIP_AUDIT)["open_by_severity"]["M"] == {"none": {"N": "1"}}
