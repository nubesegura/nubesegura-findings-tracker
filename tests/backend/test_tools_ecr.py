"""ECR images (spec 007, D1 and D2): what a report may say, what is stored of it and how its history moves."""

import copy
import gzip
import itertools
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator
from tests.backend.test_process import Cloud, app, cloud, credentials, event, items, put, state, totals
from tests.backend.test_rebuild import TARGET, contents, create, expire, live, run
from tests.backend.test_receive import CLAIMS, LIST, MemoryStore

from findings_tracker.adapters.history_table import DynamoHistory, read_event, read_finding
from findings_tracker.adapters.tools import read_scan
from findings_tracker.application.process import Stream as TableStream
from findings_tracker.application.receive import Outcome as Received
from findings_tracker.application.receive import Receive
from findings_tracker.domain import coverage, report
from findings_tracker.domain.history import Cause, EventType, Finding, Outcome, Plan, Status, StreamState, plan_scan
from findings_tracker.domain.identity import EcrIdentity, key_of
from findings_tracker.domain.registry import load_registry
from findings_tracker.domain.report import FailureReason, ReportError, ScanOrder, Severity, Tool, parse_report
from findings_tracker.domain.repository_state import ToolHistory, repository_status
from findings_tracker.domain.severity import rank

__all__ = ["cloud", "credentials"]

ROOT = Path(__file__).parents[2]
# The one repository of the list of the reception tests.
ENTRY = cast("list[dict[str, Any]]", LIST["repositories"])[0]
SCHEMA = json.loads((ROOT / "schemas/report.schema.json").read_text(encoding="utf-8"))
NOW = datetime(2030, 1, 15, 12, 0, tzinfo=UTC)
API, JOBS = "ecr-useast2-demo-shop-api-org", "ecr-useast2-demo-shop-jobs-org"


def image(name: str = API, commit: str = "a", scanned_at: datetime = NOW, total: int = 0) -> dict[str, Any]:
    return {
        "name": name,
        "commit": commit * 40,
        "digest": "sha256:" + commit * 64,
        "scanned_at": scanned_at.isoformat(),
        "total": total,
    }


def row(number: int = 1, name: str = API, **changes: Any) -> dict[str, Any]:
    return {
        "image": name,
        "package": "samplelib",
        "id": f"CVE-2099-{number:04d}",
        "severity": "high",
        "versions": ["1.0"],
        "rows": 1,
    } | changes


def ecr(*rows: dict[str, Any], images: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """A report of these rows; without `images`, one for each name of the rows, or the API image."""
    if images is None:
        names = list(dict.fromkeys(each["image"] for each in rows)) or [API]
        images = [image(name) for name in names]
    for each in images:
        each["total"] = sum(found["rows"] for found in rows if found["image"] == each["name"])
    return {
        "schema_version": 1,
        "tool": "ecr",
        "tool_version": "basic-1",
        "result": "ok",
        "images": images,
        "findings": list(rows),
    }


def failed(reason: str = "timeout") -> dict[str, Any]:
    return {"schema_version": 1, "tool": "ecr", "result": "failed", "reason": reason}


class Stream:
    def __init__(self) -> None:
        self.state = StreamState()
        self.findings: dict[str, Finding] = {}
        self.events: list[tuple[str, EventType, Cause | None]] = []
        self._ids = itertools.count(1)
        self.run = 0

    def scan(self, data: dict[str, Any], allow_empty: bool = False) -> Plan:
        self.run += 1
        parsed = parse_report(json.dumps(data).encode(), Tool.ECR)
        plan = plan_scan(
            read_scan(parsed, frozenset({Tool.ECR}) if allow_empty else frozenset()),
            stream=self.state,
            findings=list(self.findings.values()),
            order=ScanOrder(1, self.run, 1),
            commit=f"{self.run:040d}",
            at=NOW + timedelta(days=self.run),
            new_id=lambda: f"id-{next(self._ids)}",
        )
        for change in plan.changes:
            self.findings[str(change.finding.key)] = change.finding
            if change.event:
                self.events.append((change.finding.finding_id, change.event.type, change.event.cause))
        self.state = plan.stream or self.state
        return plan

    def one(self) -> Finding:
        [found] = self.findings.values()
        return found


def test_a_finding_opens_stays_closes_and_reopens_with_a_new_deadline() -> None:
    stream = Stream()
    stream.scan(ecr(row()))
    opened = stream.one()
    assert (opened.identity, opened.status) == (EcrIdentity(API, "samplelib", "CVE-2099-0001"), Status.OPEN)
    assert (opened.severity, opened.attributes.versions, opened.solved_image) == (Severity.HIGH, ("1.0",), None)

    later = NOW + timedelta(days=1)
    same = stream.scan(ecr(row(), images=[image(scanned_at=later)]))
    assert (same.changes, stream.state.images[0].scanned_at) == ((), later)

    stream.scan(ecr(images=[image(commit="b")]))
    solved = stream.one()
    assert (solved.status, stream.events[-1]) == (Status.SOLVED, ("id-1", EventType.SOLVED, None))
    # The last image that had it, not the one that no longer has it.
    assert solved.solved_image is not None
    assert (solved.solved_image.commit, solved.solved_image.scanned_at) == ("a" * 40, later)

    stream.scan(ecr(row(), images=[image(commit="c")]))
    again = stream.one()
    assert (again.status, again.solved_image, again.finding_id) == (Status.REOPENED, None, "id-1")
    assert (again.opened_at, again.open_since) == (NOW + timedelta(days=1), NOW + timedelta(days=4))


@pytest.mark.parametrize("change", [{"severity": "low"}, {"versions": ["2.0", "1.0"]}, {"severity": None}])
def test_a_new_severity_or_version_is_the_same_finding_without_an_event(change: dict[str, Any]) -> None:
    stream = Stream()
    stream.scan(ecr(row()))

    plan = stream.scan(ecr(row(**change), images=[image(commit="b")]))

    assert [each.event for each in plan.changes] == [None]
    assert stream.one().finding_id == "id-1"
    assert stream.one().severity == (change.get("severity", "high") and Severity(change.get("severity", "high")))
    assert stream.one().attributes.versions == tuple(sorted(change.get("versions", ["1.0"])))


def test_images_and_packages_are_apart_and_a_missing_image_closes_as_retired() -> None:
    stream = Stream()
    stream.scan(ecr(row(), row(name=JOBS), row(package="otherlib"), row(package=None)))
    assert len(stream.findings) == 4

    stream.scan(ecr(row()))

    causes = {
        stream.findings[k].identity: (t, c)
        for k, f in stream.findings.items()
        for i, t, c in stream.events
        if i == f.finding_id
    }
    assert causes[EcrIdentity(JOBS, "samplelib", "CVE-2099-0001")] == (EventType.SOLVED, Cause.IMAGE_RETIRED)
    assert causes[EcrIdentity(API, "otherlib", "CVE-2099-0001")] == (EventType.SOLVED, None)
    assert causes[EcrIdentity(API, "", "CVE-2099-0001")] == (EventType.SOLVED, None)
    assert [each.name for each in stream.state.images] == [API]


def test_a_new_cve_without_a_new_commit_opens() -> None:
    stream = Stream()
    stream.scan(ecr(row()))

    plan = stream.scan(ecr(row(), row(2)))

    assert [each.event and each.event.type for each in plan.changes] == [EventType.OPENED]
    assert len(stream.findings) == 2


def test_a_failed_scan_changes_nothing_and_keeps_the_images() -> None:
    stream = Stream()
    stream.scan(ecr(row()))
    images = stream.state.images

    plan = stream.scan(failed("no_image"))

    assert (plan.outcome, plan.changes, stream.state.images) == (Outcome.FAILED, (), images)


def test_an_empty_list_of_images_needs_the_permission_of_the_list() -> None:
    stream = Stream()
    stream.scan(ecr(row()))

    plan = stream.scan(ecr(images=[]))
    assert plan.scan is not None
    assert (plan.scan.reason, stream.one().status) == (FailureReason.EMPTY_SCOPE, Status.OPEN)

    stream.scan(ecr(images=[]), allow_empty=True)
    assert (stream.one().status, stream.events[-1][2], stream.state.images) == (Status.SOLVED, Cause.IMAGE_RETIRED, ())


def test_the_list_admits_the_permission_of_ecr_and_no_exception_of_a_pipeline() -> None:
    entry = ENTRY | {"workflows": {"ecr": ".github/workflows/a.yml"}, "allow_empty": ["ecr"]}
    registry = load_registry(json.dumps(LIST | {"repositories": [entry]}).encode())
    assert registry.repositories[0].allow_empty == {Tool.ECR}

    wrong = LIST | {"repositories": [entry | {"exceptions_api": ["ecr"]}]}
    with pytest.raises(Exception, match="exceptions_api"):
        load_registry(json.dumps(wrong).encode())


def test_informational_goes_between_low_and_no_severity() -> None:
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL, None]
    keys = [f"{rank(each)}#" for each in order]

    assert keys == sorted(keys) == ["1#", "2#", "3#", "4#", "45#", "5#"]


def refusal(data: object) -> tuple[FailureReason, str]:
    with pytest.raises(ReportError) as caught:
        parse_report(json.dumps(data).encode(), Tool.ECR)
    assert caught.value.path in report.FIELD_PATHS
    return caught.value.reason, caught.value.path


def changed(data: dict[str, Any], part: str, **changes: Any) -> dict[str, Any]:
    wrong = copy.deepcopy(data)
    wrong[part][0].update(changes)
    return wrong


@pytest.mark.parametrize(
    "name",
    [
        "000000000000.dkr.ecr.us-east-2.amazonaws.com/ecr-useast2-demo-shop-api-org",
        "ecr-useast2-demo-000000000000-org",
        "ecr-useast2-demo-org",
        "ecr-useast1-demo-shop-org",
        "ecr-useast2-demo-shop-org\n",
        "ecr-useast2-Demo-shop-org",
    ],
)
def test_the_name_of_an_image_follows_the_pattern_of_the_registry(name: str) -> None:
    data = changed(ecr(row()), "images", name=name)

    assert refusal(data) == (FailureReason.BAD_SCHEMA, "images[].name")
    assert not Draft202012Validator(SCHEMA).is_valid(data)


@pytest.mark.parametrize(
    ("part", "field", "value"),
    [
        ("images", "commit", "a" * 39),
        ("images", "digest", "sha256:" + "g" * 64),
        ("images", "digest", "a" * 71),
        ("images", "scanned_at", "2030-01-15T12:00:00"),
        ("images", "scanned_at", "2030-01-15T12:00:00+01:00"),
        ("images", "total", -1),
        ("findings", "package", ""),
        ("findings", "package", "two words"),
        ("findings", "package", "a\u202eb"),
        ("findings", "id", None),
        ("findings", "id", "x" * 257),
        ("findings", "severity", "undefined"),
        ("findings", "versions", ["\x00"]),
        ("findings", "rows", 0),
    ],
)
def test_a_wrong_field_of_an_image_report_is_refused(part: str, field: str, value: object) -> None:
    data = changed(ecr(row()), part, **{field: value})

    reason, path = refusal(data)

    assert (reason, path.removesuffix("[]")) == (FailureReason.BAD_SCHEMA, f"{part}[].{field}")
    assert not Draft202012Validator(SCHEMA).is_valid(data)


def test_a_date_that_does_not_exist_and_other_versions_of_the_tool_are_refused() -> None:
    data = changed(ecr(row()), "images", scanned_at="2030-02-30T12:00:00Z")
    assert refusal(data) == (FailureReason.BAD_SCHEMA, "images[].scanned_at")
    assert refusal(ecr(row()) | {"tool_version": "2"}) == (FailureReason.BAD_SCHEMA, "tool_version")
    assert refusal(ecr(row()) | {"registry": "x"}) == (FailureReason.BAD_SCHEMA, "$")


@pytest.mark.parametrize(
    ("data", "path"),
    [
        (ecr(row(), images=[image(), image()]), "images[].name"),
        (ecr(row(), row(severity="low")), "findings[]"),
        (ecr(row(package=None), row(package=None)), "findings[]"),
        (ecr(row(name=JOBS), images=[image()]), "findings[].image"),
        (changed(ecr(row()), "images", total=2), "images[].total"),
    ],
    ids=["image-twice", "key-twice", "key-without-package-twice", "image-not-listed", "total"],
)
def test_the_parts_of_an_image_report_have_to_agree(data: dict[str, Any], path: str) -> None:
    assert refusal(data) == (FailureReason.BAD_SCHEMA, path)


@pytest.mark.parametrize(
    ("data", "path"),
    [
        (ecr(images=[image(f"ecr-useast2-demo-shop-{n}-org") for n in range(21)]), "images"),
        (ecr() | {"findings": [row()] * 10_001}, "findings"),
        (changed(ecr(row()), "findings", versions=["1"] * 21), "findings[].versions"),
    ],
)
def test_the_limits_of_an_image_report_are_never_cut(data: dict[str, Any], path: str) -> None:
    assert refusal(data) == (FailureReason.TOO_LARGE, path)


def send(data: dict[str, Any]) -> tuple[Any, MemoryStore]:
    entry = ENTRY | {"workflows": {"ecr": ENTRY["workflows"]["gitleaks"]}}
    store = MemoryStore()
    use_case = Receive(load_registry(json.dumps(LIST | {"repositories": [entry]}).encode()), store, lambda: NOW)
    return use_case(CLAIMS, "ecr", lambda: gzip.compress(json.dumps(data).encode())), store


@pytest.mark.parametrize(
    ("age", "reason"),
    [
        (timedelta(hours=49), None),
        (timedelta(hours=49, seconds=1), FailureReason.OLD_RESULT),
        (-timedelta(minutes=10), None),
        (-timedelta(minutes=10, seconds=1), FailureReason.BAD_SCHEMA),
    ],
)
def test_the_reception_checks_the_age_of_each_scan(age: timedelta, reason: FailureReason | None) -> None:
    data = ecr(row(), row(name=JOBS), images=[image(), image(JOBS, scanned_at=NOW - age)])

    receipt, _ = send(data)

    assert (receipt.reason, receipt.outcome) == (reason, Received.REFUSED if reason else Received.RECEIVED)


def test_versions_digests_and_identifiers_that_look_random_are_not_secrets() -> None:
    random = "aB3dE5fG7hJ9kL1mN3pQ5rS7"
    receipt, _ = send(ecr(row(package=random, id=random, versions=[random])))

    assert receipt.outcome is Received.RECEIVED


def test_an_exception_of_pip_audit_covers_no_image_finding() -> None:
    identity = EcrIdentity(API, "samplelib", "CVE-2099-0001")
    names = frozenset({"CVE-2099-0001"})
    entries = [
        coverage.Entry(1, coverage.Result.ACCEPTED, coverage.SoftwareScope("samplelib", names), NOW.date()),
        coverage.Entry(1, coverage.Result.FALSE_POSITIVE, coverage.PipAuditMark(API, "samplelib", names)),
    ]

    found = coverage.covering(entries, [identity], repository_id=1, branch="main", today=NOW.date())

    assert found == [None]
    assert coverage.results_at(identity, [identity, EcrIdentity(API, "samplelib", "CVE-2099-0002")]) == [0]


@pytest.mark.parametrize(("hours", "old"), [(48, False), (49, True)])
def test_the_warning_counts_hours_from_the_oldest_scan_of_an_image(hours: int, old: bool) -> None:
    stream = Stream()
    oldest = NOW - timedelta(hours=hours)
    stream.scan(ecr(images=[image(), image(JOBS, scanned_at=oldest)]))
    plan = stream.scan(failed())
    assert plan.scan is not None

    for images, since in ((stream.state.images, oldest), ((), NOW - timedelta(hours=hours))):
        history = ToolHistory(plan.scan, since, images=images)
        [status] = repository_status(frozenset({Tool.ECR}), {Tool.ECR: history}, NOW).tools
        assert (status.old_since, status.old_by_days) == (since if old else None, None)


STREAM = TableStream("1482442696", Tool.ECR)


def stored(cloud: Cloud, run: int, data: dict[str, Any]) -> None:
    app(cloud)(event(put(cloud, run, data, Tool.ECR)))


def test_the_table_keeps_images_cause_and_last_image(cloud: Cloud) -> None:
    history = DynamoHistory(cloud.table, "sample-history")
    stored(cloud, 1, ecr(row(), row(severity="informational", name=JOBS)))
    assert totals(cloud, Tool.ECR) == {"high": 1, "informational": 1}
    # A stored report is processed whatever the age of its scans: only the reception checks it.
    stored(cloud, 2, ecr(row(), images=[image(scanned_at=NOW - timedelta(days=300))]))
    stored(cloud, 3, failed())

    snapshot = history.read(STREAM)
    [kept] = snapshot.record.state.images
    assert (kept.name, kept.digest, kept.scanned_at) == (API, "sha256:" + "a" * 64, NOW - timedelta(days=300))
    [gone] = [each.finding for each in snapshot.findings if not each.finding.is_open]
    assert gone.solved_image is not None
    assert (gone.solved_image.name, gone.solved_image.scanned_at) == (JOBS, NOW)
    assert [each.cause for each in history.events(gone.finding_id)] == [None, Cause.IMAGE_RETIRED]
    assert list(history.open_without_severity()) == []


def test_a_scan_too_large_for_the_table_keeps_the_images(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    stored(cloud, 1, ecr(row()))
    before = state(cloud, Tool.ECR)["images"]
    monkeypatch.setattr("findings_tracker.adapters.history_table.MAX_ITEM_BYTES", 100)

    stored(cloud, 2, ecr(row(), row(2), images=[image(commit="b")]))

    assert state(cloud, Tool.ECR)["images"] == before
    assert state(cloud, Tool.ECR)["last_scan"]["M"]["reason"] == {"S": "too_large"}


@pytest.mark.parametrize("expired", [(), (1,)], ids=["every-report", "from-the-second"])
def test_a_rebuild_gives_the_same_images_causes_and_copies(cloud: Cloud, expired: tuple[int, ...]) -> None:
    old = NOW - timedelta(days=200)
    for number, data in enumerate(
        (
            ecr(row(), row(name=JOBS), images=[image(scanned_at=old), image(JOBS, scanned_at=old)]),
            ecr(row(), images=[image(scanned_at=old)]),
            failed(),
        ),
        start=1,
    ):
        live(cloud, number, data, Tool.ECR)
    expire(cloud, *expired)
    create(cloud)

    assert run(cloud) == 0

    assert contents(cloud, TARGET) == contents(cloud, "sample-history")


def test_the_identifier_of_an_image_is_never_asked_to_the_public_database(cloud: Cloud) -> None:
    stored(cloud, 1, ecr(row(severity=None)))

    assert not [each for each in items(cloud) if each["PK"]["S"].startswith("V#")]


def test_items_stored_before_images_are_read_the_same(cloud: Cloud) -> None:
    app(cloud)(event(put(cloud, 1, json.loads((ROOT / "samples/gitleaks/appeared.json").read_bytes()), Tool.GITLEAKS)))
    app(cloud)(event(put(cloud, 2, json.loads((ROOT / "samples/gitleaks/solved.json").read_bytes()), Tool.GITLEAKS)))

    # Nothing of the images is written for another tool, so its items keep the shape that they had.
    for each in items(cloud):
        assert not {"images", "solved_image", "cause"} & each.keys()
    history = DynamoHistory(cloud.table, "sample-history")
    snapshot = history.read(TableStream(STREAM.repository_key, Tool.GITLEAKS))
    assert snapshot.record.state.images == ()
    assert {each.finding.solved_image for each in snapshot.findings} == {None}
    assert {e.cause for each in snapshot.findings for e in history.events(each.finding.finding_id)} == {None}


def test_the_key_of_an_image_finding_is_its_own() -> None:
    first = key_of(EcrIdentity(API, "samplelib", "CVE-2099-0001"))

    assert str(first).startswith("K#v1#")
    assert first != key_of(EcrIdentity(JOBS, "samplelib", "CVE-2099-0001"))
    assert first != key_of(EcrIdentity(API, "", "CVE-2099-0001"))


def test_an_unknown_tool_is_not_read_as_another_one() -> None:
    with pytest.raises(ValueError, match="trivy"):
        read_finding(
            "trivy",
            {"attributes": {"line": None}, "identity": {}, "finding_id": "", "key_version": 1, "key_digest": ""},
        )
    assert (
        read_event(
            "x", {"SK": f"E#{ScanOrder(1, 1, 1)}#opened", "at": NOW.isoformat(), "commit": "", "tool_version": None}
        ).cause
        is None
    )


@pytest.mark.parametrize(
    "reports",
    [
        (
            ecr(row(), row(2)),
            ecr(row(), images=[image(commit="b")]),
            ecr(row(), images=[image(commit="c")]),
        ),
        (ecr(row()), failed()),
    ],
    ids=["closed-by-the-first-after-the-cut", "only-failures-after-the-cut"],
)
def test_a_rebuild_keeps_the_images_of_each_moment(cloud: Cloud, reports: tuple[dict[str, Any], ...]) -> None:
    for number, data in enumerate(reports, start=1):
        live(cloud, number, data, Tool.ECR)
    expire(cloud, 1)
    create(cloud)

    assert run(cloud) == 0

    assert contents(cloud, TARGET) == contents(cloud, "sample-history")
