"""The reader of the images (spec 007, design section 3), with fake answers of ECR and STS and a false clock."""

import json
import logging
import os
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.awsrequest import AWSResponse
from botocore.compat import HTTPHeaders
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber
from sender import ecr, main, send
from sender.evidence import ScanFailed

from findings_tracker.domain.report import Tool, parse_report

NOW = datetime(2030, 3, 1, 12, tzinfo=UTC)
BEFORE, AFTER = NOW - timedelta(hours=20), NOW - timedelta(minutes=5)
NAME, OTHER = "ecr-useast2-demo-web-api-org", "ecr-useast2-demo-web-jobs-org"
DIGEST = "sha256:" + "d" * 64
# False values that would show if anything of AWS reached the output.
ACCOUNT = "999999999999"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/demo-leak-role"
KEYS = ("fake-leak-access-key", "leak-secret-key", "leak-session-token")
SECRETS = (ACCOUNT, "demo-leak-role", DIGEST, "leak-package", "CVE-2099-7777", "leak-", "amazonaws")
LISTS = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")


def git(folder: Path, *words: str, day: int = 1) -> str:
    command = ["git", "-C", str(folder), "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", *words]
    environ = os.environ | {"GIT_COMMITTER_DATE": f"2030-01-{day:02d}T00:00:00+00:00"}
    return subprocess.run(command, check=True, capture_output=True, text=True, env=environ).stdout.strip()  # noqa: S603


@pytest.fixture(scope="module")
def branch(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str, str, str]:
    """A branch with two commits of its own and one that only its second parent has: newest first."""
    folder = tmp_path_factory.mktemp("repository")
    git(folder, "init", "-q", "-b", "main")
    git(folder, "commit", "-q", "--allow-empty", "-m", "first")
    old = git(folder, "rev-parse", "HEAD")
    git(folder, "checkout", "-q", "-b", "side")
    git(folder, "commit", "-q", "--allow-empty", "-m", "side", day=2)
    side = git(folder, "rev-parse", "HEAD")
    git(folder, "checkout", "-q", "main")
    git(folder, "merge", "-q", "--no-ff", "-m", "merge", "side", day=3)
    return folder, git(folder, "rev-parse", "HEAD"), old, side


def row(identifier: str = "CVE-2099-7777", package: str | None = "leak-package", **other: str) -> dict[str, Any]:
    attributes = [{"key": "package_version", "value": other.get("version", "1.0")}]
    if package is not None:
        attributes.append({"key": "package_name", "value": package})
    return {"name": identifier, "severity": other.get("severity", "HIGH"), "attributes": attributes}


class Registry:
    """ECR and STS that answer, in order, what a test queued. The stubs check each answer against the real model."""

    def __init__(self) -> None:
        self.sts = ecr._client("sts", None)
        self.ecr = ecr._client("ecr", KEYS)
        self.stubs = {"sts": Stubber(self.sts), "ecr": Stubber(self.ecr)}
        for stub in self.stubs.values():
            stub.activate()
        self.keys: tuple[str, str, str] | None = None
        self.time = 0.0
        self.sleeps = 0

    def connect(self, service: str, keys: tuple[str, str, str] | None) -> Any:
        self.keys = keys or self.keys
        return self.sts if service == "sts" else self.ecr

    def sleep(self, seconds: float) -> None:
        self.time += seconds
        self.sleeps += 1

    def runtime(self, **environ: str) -> send.Runtime:
        def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
            assert url.endswith("&audience=sts.amazonaws.com")
            return 200, b'{"value": "leak-github-token"}'

        defaults = {send.TOKEN_URL_VARIABLE: "https://token.example/id?v=2", send.TOKEN_REQUEST_VARIABLE: "fake"}
        defaults |= {"ECR_READ_ROLE_ARN": ROLE}
        return send.Runtime(defaults | environ, transport, lambda: self.time, self.sleep)

    def add(self, operation: str, answer: Mapping[str, Any], service: str = "ecr") -> None:
        self.stubs[service].add_response(operation, dict(answer))

    def error(self, operation: str, code: str, status: int = 400, service: str = "ecr") -> None:
        message = f"{ROLE} is not authorized on {ACCOUNT}.dkr.ecr.us-east-2.amazonaws.com {DIGEST}"
        self.stubs[service].add_client_error(operation, code, message, status)

    def entered(self) -> None:
        expiration = NOW + timedelta(minutes=20)
        credentials = dict(zip(("AccessKeyId", "SecretAccessKey", "SessionToken"), KEYS, strict=True))
        answer = {"Credentials": credentials | {"Expiration": expiration}}
        self.add("assume_role_with_web_identity", answer, "sts")

    def listed(self, *tags: str, more: str | None = None, media: str = "application/x-demo") -> None:
        details = [{"imageDigest": DIGEST, "imageTags": [tag], "imageManifestMediaType": media} for tag in tags]
        self.add("describe_images", {"imageDetails": details} | ({"nextToken": more} if more else {}))

    def read(
        self,
        status: str = "COMPLETE",
        date: datetime | None = AFTER,
        rows: list[dict[str, Any]] | None = None,
        more: str | None = None,
        count: int | None = None,
    ) -> None:
        rows = rows or []
        found: dict[str, Any] = {
            "findings": rows,
            "findingSeverityCounts": {"HIGH": len(rows) if count is None else count},
        }
        if date:
            found["imageScanCompletedAt"] = date
        answer = {"imageScanStatus": {"status": status}, "imageScanFindings": found}
        self.add("describe_image_scan_findings", answer | ({"nextToken": more} if more else {}))

    def started(self, previous: datetime | None = BEFORE, refused: str | None = None) -> None:
        if previous:
            self.read(date=previous)
        else:
            self.error("describe_image_scan_findings", "ScanNotFoundException")
        if refused:
            self.error("start_image_scan", refused)
        else:
            self.add("start_image_scan", {})

    def scan(self, folder: Path, images: str = NAME, **environ: str) -> dict[str, Any]:
        data = ecr.scan(images, folder, self.runtime(**environ), connect=self.connect, now=lambda: NOW)
        parse_report(data, Tool.ECR)
        for stub in self.stubs.values():
            stub.assert_no_pending_responses()
        loaded: dict[str, Any] = json.loads(data)
        return loaded

    def fails(self, folder: Path, images: str = NAME, **environ: str) -> str:
        with pytest.raises(ScanFailed) as failed:
            self.scan(folder, images, **environ)
        for stub in self.stubs.values():
            stub.assert_no_pending_responses()
        return str(failed.value.reason)


@pytest.fixture
def registry() -> Registry:
    return Registry()


def ready(registry: Registry, commit: str, previous: datetime | None = BEFORE, refused: str | None = None) -> None:
    registry.entered()
    registry.listed(commit)
    registry.started(previous, refused)


def test_the_newest_commit_of_the_first_parent_with_an_image_is_read_whole(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    folder, _, old, side = branch
    registry.entered()
    # Archived images are asked too, or an older one would pass as current. The side commit is newer than `old`.
    registry.stubs["ecr"].add_response(
        "describe_images",
        {"imageDetails": [], "nextToken": "next"},
        {"repositoryName": NAME, "maxResults": 1000, "filter": {"tagStatus": "TAGGED", "imageStatus": "ANY"}},
    )
    registry.listed(side, old, "latest")
    registry.started()
    rows = [row(severity="LOW", version="1.0"), row(severity="CRITICAL", version="2.0"), row(package=None)]
    rows += [row("CVE-2099-0002", severity="UNDEFINED"), row("CVE-2099-0003", severity="INFORMATIONAL")]
    registry.read(rows=rows[:2], more="two", count=5)
    registry.read(rows=rows[2:], count=5)
    report = registry.scan(folder)
    assert report["images"] == [
        {"name": NAME, "commit": old, "digest": DIGEST, "scanned_at": AFTER.isoformat(), "total": 5}
    ]
    found = [(each["package"], each["severity"], each["versions"], each["rows"]) for each in report["findings"]]
    assert found == [
        ("leak-package", "critical", ["1.0", "2.0"], 2),
        (None, "high", ["1.0"], 1),
        ("leak-package", None, ["1.0"], 1),
        ("leak-package", "informational", ["1.0"], 1),
    ]
    assert registry.keys == KEYS


def test_all_the_images_are_in_one_report_and_wait_together(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    folder, head, *_ = branch
    registry.entered()
    registry.listed(head)
    registry.listed(head)
    registry.started()
    registry.started(previous=None)
    registry.read("IN_PROGRESS", None)
    registry.read()
    registry.read(rows=[row()])
    report = registry.scan(folder, f"{NAME} {OTHER}")
    assert [(image["name"], image["total"]) for image in report["images"]] == [(NAME, 1), (OTHER, 0)]
    assert registry.sleeps == 1


def test_one_image_of_two_that_cannot_be_read_fails_the_whole_scan(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    registry.entered()
    registry.listed(branch[1])
    registry.listed()
    assert registry.fails(branch[0], f"{NAME} {OTHER}") == "no_image"


def test_none_alone_sends_an_empty_list_without_entering_aws(tmp_path: Path) -> None:
    runtime = send.Runtime({}, lambda *_: pytest.fail("no request"))
    data = ecr.scan("none", tmp_path, runtime, connect=lambda *_: pytest.fail("no client"))
    parse_report(data, Tool.ECR)
    assert json.loads(data)["images"] == []


@pytest.mark.parametrize(
    ("images", "reason"),
    [
        ("", "tool_error"),
        ("  ", "tool_error"),
        (f"none {NAME}", "tool_error"),
        (" none", "tool_error"),
        (f"{NAME} {NAME}", "tool_error"),
        ("web-api", "tool_error"),
        (f"ecr-useast2-demo-{ACCOUNT}-org", "tool_error"),
        (" ".join(f"ecr-useast2-demo-web-{number}-org" for number in range(21)), "too_large"),
    ],
)
def test_a_wrong_list_of_images_fails_before_entering(images: str, reason: str, tmp_path: Path) -> None:
    with pytest.raises(ScanFailed) as failed:
        ecr.scan(images, tmp_path, send.Runtime({}), connect=lambda *_: pytest.fail("no client"))
    assert str(failed.value.reason) == reason


def test_a_shallow_clone_or_no_repository_fails(tmp_path: Path, branch: tuple[Path, str, str, str]) -> None:
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{branch[0]}", "shallow")
    for folder in (tmp_path / "shallow", tmp_path):
        assert Registry().fails(folder) == "setup_failed"


@pytest.mark.parametrize("media", LISTS)
def test_an_image_of_several_architectures_is_not_supported(
    media: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    registry.entered()
    registry.listed(branch[1], media=media)
    assert registry.fails(branch[0]) == "image_not_supported"


def test_a_sixth_page_of_images_makes_the_result_incomplete(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    registry.entered()
    for _ in range(5):
        registry.listed(branch[1], more="more")
    assert registry.fails(branch[0]) == "incomplete_result"


@pytest.mark.parametrize("operation", ["describe_images", "describe_image_scan_findings"])
@pytest.mark.parametrize("code", ["AccessDeniedException", "RepositoryNotFoundException"])
def test_a_registry_that_cannot_be_read(
    operation: str, code: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    registry.entered()
    if operation != "describe_images":
        registry.listed(branch[1])
    registry.error(operation, code)
    assert registry.fails(branch[0]) == "registry_unreadable"


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("UnsupportedImageTypeException", "image_not_supported"),
        ("ImageArchivedException", "scan_failed"),
        ("ImageNotFoundException", "scan_failed"),
        ("AccessDeniedException", "registry_unreadable"),
    ],
)
def test_a_start_that_is_refused(
    code: str, reason: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1], refused=code)
    assert registry.fails(branch[0]) == reason


def test_an_image_that_is_gone_before_the_start_is_a_failed_scan(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    registry.entered()
    registry.listed(branch[1])
    registry.error("describe_image_scan_findings", "ImageNotFoundException")
    assert registry.fails(branch[0]) == "scan_failed"


@pytest.mark.parametrize("levels", [("LOW", "CRITICAL"), ("CRITICAL", "LOW"), ("UNDEFINED", "CRITICAL")])
def test_the_highest_severity_wins_in_any_order(levels: tuple[str, str]) -> None:
    assert ecr._joined(NAME, [row(severity=level) for level in levels])[0]["severity"] == "critical"


@pytest.mark.parametrize(("hours", "reason"), [(47, None), (49, "old_result")])
def test_refused_by_the_limit_of_a_day_the_last_result_is_used_if_recent(
    hours: int, reason: str | None, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    last = NOW - timedelta(hours=hours)
    ready(registry, branch[1], last, refused="LimitExceededException")
    registry.read(date=last)
    if reason:
        assert registry.fails(branch[0]) == reason
    else:
        assert registry.scan(branch[0])["images"][0]["scanned_at"] == last.isoformat()


def test_refused_by_the_limit_it_waits_for_the_scan_that_is_running(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1], None, refused="LimitExceededException")
    registry.read("IN_PROGRESS", None)
    registry.read()
    assert registry.scan(branch[0])["findings"] == []


def test_after_an_accepted_start_only_a_later_date_counts(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1])
    # The state of the scan before, then its old result, then nothing yet.
    registry.read("FAILED", None)
    registry.read(date=BEFORE)
    registry.error("describe_image_scan_findings", "ScanNotFoundException")
    registry.read("PENDING", None)
    registry.read()
    assert registry.scan(branch[0])["images"][0]["scanned_at"] == AFTER.isoformat()
    assert registry.sleeps == 4


@pytest.mark.parametrize(
    ("status", "reason"),
    [("UNSUPPORTED_IMAGE", "image_not_supported")]
    + [
        (status, "scan_failed")
        for status in (
            "FAILED",
            "SCAN_ELIGIBILITY_EXPIRED",
            "FINDINGS_UNAVAILABLE",
            "LIMIT_EXCEEDED",
            "IMAGE_ARCHIVED",
            "IMAGE_SIZE_EXCEEDED",
            "ACTIVE",
            "SOMETHING_NEW",
        )
    ],
)
@pytest.mark.parametrize("refused", [None, "LimitExceededException"])
def test_a_state_without_a_result_ends_from_the_second_reading_of_an_accepted_start(
    status: str, reason: str, refused: str | None, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1], refused=refused)
    for _ in range(1 if refused else 2):
        # Also with a recent date: only a complete result counts.
        registry.read(status, AFTER)
    assert registry.fails(branch[0]) == reason
    assert registry.sleeps == (0 if refused else 1)


@pytest.mark.parametrize(
    ("code", "status"), [("ThrottlingException", 400), ("ServerException", 500), ("Unknown", 429), ("Unknown", 503)]
)
def test_a_passing_error_is_tried_again(
    code: str, status: int, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1])
    registry.error("describe_image_scan_findings", code, status)
    registry.read()
    assert registry.scan(branch[0])["result"] == "ok"


@pytest.mark.parametrize(
    ("code", "reason"), [("ImageNotFoundException", "scan_failed"), ("AccessDeniedException", "registry_unreadable")]
)
def test_an_error_that_does_not_pass_ends_the_wait(
    code: str, reason: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1])
    registry.error("describe_image_scan_findings", code)
    assert registry.fails(branch[0]) == reason
    assert registry.sleeps == 0


def lost(**_: object) -> None:
    raise EndpointConnectionError(endpoint_url=f"https://{ACCOUNT}.example")


@pytest.mark.parametrize(
    ("answer", "reason"), [("pending", "timeout"), ("error", "registry_unreadable"), ("network", "registry_unreadable")]
)
def test_the_wait_ends_after_thirteen_minutes(
    answer: str, reason: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1])
    if answer == "network":

        def cut(**_: object) -> None:
            registry.ecr.meta.events.register_first("before-call.ecr.DescribeImageScanFindings", lost)

        registry.ecr.meta.events.register("after-call.ecr.StartImageScan", cut)
    else:
        for _ in range(79):
            if answer == "pending":
                registry.read("PENDING", None)
            else:
                registry.error("describe_image_scan_findings", "ServerException", 500)
    assert registry.fails(branch[0]) == reason
    assert (registry.sleeps, registry.time) == (78, 780)


def test_a_clock_that_does_not_move_cannot_make_the_wait_endless(
    registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    ready(registry, branch[1])
    registry.sleep = lambda seconds: None  # type: ignore[method-assign]
    for _ in range(79):
        registry.read("PENDING", None)
    assert registry.fails(branch[0]) == "timeout"


@pytest.mark.parametrize(
    "case",
    ["other date", "fewer rows", "no counts", "no identifier", "hidden character", "later severity", "first severity"],
)
def test_a_result_that_is_not_complete(case: str, registry: Registry, branch: tuple[Path, str, str, str]) -> None:
    ready(registry, branch[1])
    if case == "other date":
        registry.read(rows=[row()], more="two", count=2)
        registry.read(date=NOW, rows=[row("CVE-2099-0002")], count=2)
    elif case == "fewer rows":
        registry.read(rows=[row()], count=2)
    elif case == "no counts":
        found = {"imageScanCompletedAt": AFTER, "findings": []}
        registry.add(
            "describe_image_scan_findings", {"imageScanStatus": {"status": "COMPLETE"}, "imageScanFindings": found}
        )
    elif case.endswith("severity"):
        levels = ("HIGH", "NEW") if case == "later severity" else ("NEW", "HIGH")
        registry.read(rows=[row(severity=level) for level in levels])
    elif case == "no identifier":
        registry.read(rows=[{"severity": "HIGH"}])
    else:
        registry.read(rows=[row(package="leak\u202epackage")])
    assert registry.fails(branch[0]) == "incomplete_result"


def test_zero_findings_need_a_date(registry: Registry, branch: tuple[Path, str, str, str]) -> None:
    ready(registry, branch[1], None, refused="LimitExceededException")
    for _ in range(79):
        registry.read(date=None)
    assert registry.fails(branch[0]) == "timeout"


def test_there_are_thirty_pages_for_all_the_images(registry: Registry, branch: tuple[Path, str, str, str]) -> None:
    registry.entered()
    registry.listed(branch[1])
    registry.listed(branch[1])
    registry.started()
    registry.started()
    for _ in range(2):
        registry.read(rows=[row()], more="more", count=100)
    for _ in range(28):
        registry.read(rows=[row()], more="more", count=100)
    assert registry.fails(branch[0], f"{NAME} {OTHER}") == "incomplete_result"


@pytest.mark.parametrize("many", ["findings", "versions"])
def test_too_many_findings_or_versions(many: str, registry: Registry, branch: tuple[Path, str, str, str]) -> None:
    ready(registry, branch[1])
    if many == "versions":
        registry.read(rows=[row(version=f"{number}") for number in range(21)])
    else:
        rows = [row(f"CVE-2099-{number}") for number in range(10_001)]
        for first in range(0, 10_001, 1000):
            registry.read(rows=rows[first : first + 1000], more="more" if first < 10_000 else None, count=10_001)
    assert registry.fails(branch[0]) == "too_large"


@pytest.mark.parametrize("case", ["no role", "denied", "no token", "no session token"])
def test_without_the_three_values_of_its_session_it_does_not_call_ecr(
    case: str, registry: Registry, branch: tuple[Path, str, str, str]
) -> None:
    environ: dict[str, str] = {}
    if case == "no role":
        environ = {"ECR_READ_ROLE_ARN": ""}
    elif case == "denied":
        registry.error("assume_role_with_web_identity", "AccessDenied", 403, "sts")
    elif case == "no session token":
        credentials = {"AccessKeyId": KEYS[0], "SecretAccessKey": KEYS[1], "SessionToken": "", "Expiration": NOW}
        registry.add("assume_role_with_web_identity", {"Credentials": credentials}, "sts")
    runtime = registry.runtime(**environ)
    if case == "no token":
        runtime = send.Runtime(runtime.environ, lambda *_: (500, b""))
    with pytest.raises(ScanFailed) as failed:
        ecr.scan(NAME, branch[0], runtime, connect=registry.connect)
    assert (str(failed.value.reason), registry.keys) == ("registry_unreadable", None)


def test_nothing_of_the_machine_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "config"
    config.write_text("[default]\nendpoint_url = https://other.example\naws_access_key_id = machine\n")
    hostile = {name: "https://other.example" for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_ECR", "HTTPS_PROXY")}
    hostile |= {"AWS_ENDPOINT_URL_STS": "https://other.example", "AWS_PROFILE": "missing", "AWS_REGION": "eu-west-1"}
    hostile |= {"AWS_CONFIG_FILE": str(config), "AWS_SHARED_CREDENTIALS_FILE": str(config)}
    hostile |= {"AWS_ACCESS_KEY_ID": "machine", "AWS_SECRET_ACCESS_KEY": "machine", "AWS_SESSION_TOKEN": "machine"}
    hostile |= {"AWS_CA_BUNDLE": str(tmp_path / "none"), "AWS_USE_FIPS_ENDPOINT": "true"}
    hostile |= {"REQUESTS_CA_BUNDLE": str(tmp_path / "none")}
    for name, value in hostile.items():
        monkeypatch.setenv(name, value)
    sent: list[tuple[str, str]] = []

    def answer(request: Any, **_: object) -> AWSResponse:
        signed = request.headers.get("Authorization", b"")
        sent.append((request.url, signed.decode() if isinstance(signed, bytes) else signed))
        raise EndpointConnectionError(endpoint_url=request.url)

    for service, keys in (("sts", None), ("ecr", KEYS)):
        client = ecr._client(service, keys)
        client.meta.events.register("before-send", answer)
        # What the connection really has, whatever the configuration says.
        http = vars(vars(client)["_endpoint"].http_session)
        assert http["_verify"] is True
        assert not vars(http["_proxy_config"])["_proxies"]
        with pytest.raises(EndpointConnectionError):
            if keys:
                client.describe_images(repositoryName=NAME)
            else:
                client.assume_role_with_web_identity(RoleArn=ROLE, RoleSessionName="demo", WebIdentityToken="demo")
    assert {url for url, _ in sent} == {
        "https://sts.us-east-2.amazonaws.com/",
        "https://api.ecr.us-east-2.amazonaws.com/",
    }
    assert {signed.split("/")[0] for url, signed in sent if "sts." in url} == {""}
    assert {signed.split("/")[0] for url, signed in sent if "ecr." in url} == {f"AWS4-HMAC-SHA256 Credential={KEYS[0]}"}
    assert os.environ["AWS_ACCESS_KEY_ID"] == "machine"


def test_the_daily_limit_is_asked_once() -> None:
    client = ecr._client("ecr", KEYS)
    sent: list[str] = []

    def refused(request: Any, **_: object) -> AWSResponse:
        sent.append(request.url)
        answer = AWSResponse(request.url, 400, HTTPHeaders(), None)
        answer.__dict__["_content"] = b'{"__type": "LimitExceededException", "message": "demo"}'
        return answer

    client.meta.events.register("before-send", refused)
    with pytest.raises(client.exceptions.LimitExceededException):
        client.start_image_scan(repositoryName=NAME, imageId={"imageDigest": DIGEST})
    assert len(sent) == 1


def test_the_libraries_of_aws_have_a_handler_so_that_python_prints_nothing_of_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loggers = [logging.getLogger(name) for name in ("boto3", "botocore", "urllib3")]
    for logger in loggers:
        monkeypatch.setattr(logger, "handlers", [])
    with pytest.raises(ScanFailed):
        ecr.scan(NAME, tmp_path, send.Runtime({}))
    assert all(any(isinstance(each, logging.NullHandler) for each in logger.handlers) for logger in loggers)


def run_step(
    registry: Registry, folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> str:
    """The whole step, from its arguments to what the log of the job shows."""
    runtime = registry.runtime(**{send.URL_VARIABLE: "https://reception.example/reports"})
    github = runtime.transport

    def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        if method == "POST":
            return 202, b""
        if url.endswith("sts.amazonaws.com"):
            return github(method, url, headers, body)
        return 200, b'{"value": "leak-portal-token"}'

    monkeypatch.setattr(ecr, "_client", registry.connect)
    step = send.Runtime(runtime.environ, transport, runtime.clock, runtime.sleep)
    assert main.main(["ecr", f"--images={NAME}", "--repository", str(folder)], step) == 0
    output = "".join(capsys.readouterr())
    assert not [value for value in SECRETS if value in output]
    return output


def test_the_log_says_only_that_it_was_sent(
    registry: Registry,
    branch: tuple[Path, str, str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ready(registry, branch[1], None)
    registry.read(rows=[row()], date=datetime.now(UTC))
    assert run_step(registry, branch[0], monkeypatch, capsys) == "The ecr report was received.\n"


@pytest.mark.parametrize("operation", ["assume_role_with_web_identity", "describe_images", "start_image_scan"])
def test_an_error_of_aws_never_reaches_the_log(
    operation: str,
    registry: Registry,
    branch: tuple[Path, str, str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if operation == "assume_role_with_web_identity":
        registry.error(operation, "AccessDenied", 403, "sts")
    else:
        registry.entered()
        if operation == "start_image_scan":
            registry.listed(branch[1])
            registry.read()
        registry.error(operation, "AccessDeniedException")
    output = run_step(registry, branch[0], monkeypatch, capsys)
    assert output.splitlines()[0] == "::warning::The ecr scan failed (registry_unreadable)."


def test_without_boto3_the_scan_is_sent_as_failed(
    branch: tuple[Path, str, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ScanFailed) as failed:
        ecr.scan(NAME, branch[0], send.Runtime({}))
    assert str(failed.value.reason) == "setup_failed"
