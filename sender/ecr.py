"""The reading step of `tool: ecr` (spec 007, design section 3).

It exchanges the token of GitHub for a short session that lives only here, takes the image of the newest commit of the
branch that has one, starts its scan, waits and reads all of it. Nothing of AWS is printed or raised: every end without
a result is one of the closed reasons.
"""

import logging
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from findings_tracker.domain.report import (
    IMAGE_TOOL_VERSION,
    MAX_IMAGES,
    SHAPES,
    FailureReason,
    ListOf,
    Record,
    ReportError,
    Severity,
    ShapeError,
    Tool,
    parse_report,
)
from sender import send
from sender.evidence import GIT_SECONDS, ScanFailed, execute
from sender.fields import report

ROLE_VARIABLE = "ECR_READ_ROLE_ARN"
REGION = "us-east-2"
ENDPOINTS = {"sts": f"https://sts.{REGION}.amazonaws.com", "ecr": f"https://api.ecr.{REGION}.amazonaws.com"}
SESSION_SECONDS = 1200
POLL_SECONDS, WAIT_SECONDS = 10, 13 * 60
MAX_IMAGE_PAGES, MAX_FINDING_PAGES = 5, 30
MAX_AGE = timedelta(hours=48)
_LIST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
_START_REFUSALS = {
    "UnsupportedImageTypeException": FailureReason.IMAGE_NOT_SUPPORTED,
    "ImageArchivedException": FailureReason.SCAN_FAILED,
    "ImageNotFoundException": FailureReason.SCAN_FAILED,
}
_PASSING_CODES = ("ThrottlingException", "ServerException")
_RANKS = {level: rank for rank, level in enumerate([*(severity.value for severity in Severity), None])}
# The name of an image, as the contract of the report admits it.
_NAME = cast(Record, cast(ListOf, SHAPES["EcrReport"].fields["images"]).item).fields["name"]

type Keys = tuple[str, str, str]
type Connect = Callable[[str, Keys | None], Any]


@dataclass
class _Image:
    name: str
    commit: str
    digest: str
    previous: datetime | None = None
    accepted: bool = False
    reads: int = 0


def _client(service: str, keys: Keys | None) -> Any:
    """A client with only what is given here: no profile, file, address, certificate or proxy of the machine."""
    try:
        import boto3
        import botocore.session
        from botocore import UNSIGNED
        from botocore.config import Config
    except ImportError:
        raise ScanFailed(FailureReason.SETUP_FAILED) from None
    nothing: dict[str, str | None] = {"profile": None, "data_path": None, "ca_bundle": None}
    nothing |= {"config_file": os.devnull, "credentials_file": os.devnull}
    variables = {name: (None, None, value, None) for name, value in nothing.items()}
    session = boto3.Session(botocore_session=botocore.session.Session(session_vars=variables))
    config = Config(  # type: ignore[call-arg]  # the stubs lack one of these options
        signature_version=None if keys else UNSIGNED,
        proxies={},
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
        connect_timeout=5,
        read_timeout=20,
        # `standard` would retry the daily limit of a scan (`LimitExceededException`), which does not pass.
        retries={"total_max_attempts": 3, "mode": "legacy"},
    )
    key, secret, token = keys or (None, None, None)
    return session.client(
        cast(Any, service),
        region_name=REGION,
        endpoint_url=ENDPOINTS[service],
        verify=True,
        config=config,
        aws_access_key_id=key,
        aws_secret_access_key=secret,
        aws_session_token=token,
    )


def _enter(runtime: send.Runtime, connect: Connect) -> Any:
    """The client of ECR, with a session of the role and nothing else."""
    sts = connect("sts", None)
    try:
        _, token = send.request_token("sts.amazonaws.com", runtime)
        given = sts.assume_role_with_web_identity(
            RoleArn=runtime.environ[ROLE_VARIABLE],
            RoleSessionName="findings-ecr-reader",
            WebIdentityToken=token,
            DurationSeconds=SESSION_SECONDS,
        )["Credentials"]
        keys = (given["AccessKeyId"], given["SecretAccessKey"], given["SessionToken"])
        if not all(keys):
            raise ValueError("no session")
    except Exception:
        raise ScanFailed(FailureReason.REGISTRY_UNREADABLE) from None
    return connect("ecr", keys)


def _commits(repository: Path) -> list[str]:
    """The commits of the branch by its first parent, newest first."""

    def git(*words: str) -> list[str]:
        done = execute(["git", "-C", str(repository), *words], seconds=GIT_SECONDS, cwd=repository)
        if done.returncode:
            raise ScanFailed(FailureReason.SETUP_FAILED)
        return done.stdout.split()

    if git("rev-parse", "--is-shallow-repository") != ["false"]:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    return git("rev-list", "--first-parent", "HEAD")


def _current(ecr: Any, name: str, commits: list[str]) -> _Image:
    tagged: dict[str, Any] = {}
    # By default the archived images are hidden, and an older one would pass as current.
    request: dict[str, Any] = {"repositoryName": name, "maxResults": 1000}
    request["filter"] = {"tagStatus": "TAGGED", "imageStatus": "ANY"}
    for _ in range(MAX_IMAGE_PAGES):
        page = ecr.describe_images(**request)
        tagged |= {tag: detail for detail in page["imageDetails"] for tag in detail.get("imageTags", [])}
        if not page.get("nextToken"):
            break
        request["nextToken"] = page["nextToken"]
    else:
        raise ScanFailed(FailureReason.INCOMPLETE_RESULT)
    commit = next((commit for commit in commits if commit in tagged), None)
    if commit is None:
        raise ScanFailed(FailureReason.NO_IMAGE)
    if tagged[commit].get("imageManifestMediaType") in _LIST_TYPES:
        raise ScanFailed(FailureReason.IMAGE_NOT_SUPPORTED)
    return _Image(name, commit, tagged[commit]["imageDigest"])


def _findings(ecr: Any, image: _Image, token: str | None = None) -> Any:
    more = {"nextToken": token} if token else {}
    image_id = {"imageDigest": image.digest}
    return ecr.describe_image_scan_findings(repositoryName=image.name, imageId=image_id, maxResults=1000, **more)


def _date(answer: Any) -> datetime | None:
    found: datetime | None = answer.get("imageScanFindings", {}).get("imageScanCompletedAt")
    return found


def _start(ecr: Any, image: _Image) -> None:
    from botocore.exceptions import ClientError

    try:
        image.previous = _date(_findings(ecr, image))
    except ClientError as error:
        if (code := error.response["Error"]["Code"]) != "ScanNotFoundException":
            raise ScanFailed(_START_REFUSALS.get(code, FailureReason.REGISTRY_UNREADABLE)) from None
    try:
        ecr.start_image_scan(repositoryName=image.name, imageId={"imageDigest": image.digest})
    except ClientError as error:
        code = error.response["Error"]["Code"]
        # Once in 24 hours: it waits for the scan that runs, or uses the last result.
        if code == "LimitExceededException":
            return
        raise ScanFailed(_START_REFUSALS.get(code, FailureReason.REGISTRY_UNREADABLE)) from None
    image.accepted = True


def _look(ecr: Any, image: _Image) -> Any:
    """The answer with the result; or, to go on waiting, the reason to give if the time ends here."""
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        answer = _findings(ecr, image)
    except ClientError as error:
        code, status = error.response["Error"]["Code"], error.response["ResponseMetadata"]["HTTPStatusCode"]
        if code == "ScanNotFoundException":
            return FailureReason.TIMEOUT
        if code in _PASSING_CODES or status == 429 or status >= 500:
            return FailureReason.REGISTRY_UNREADABLE
        gone = code == "ImageNotFoundException"
        raise ScanFailed(FailureReason.SCAN_FAILED if gone else FailureReason.REGISTRY_UNREADABLE) from None
    except BotoCoreError:
        return FailureReason.REGISTRY_UNREADABLE
    image.reads += 1
    state = answer.get("imageScanStatus", {}).get("status")
    date = _date(answer)
    # After an accepted start the old result still reads as complete: only a later date counts.
    if state == "COMPLETE" and date and (not image.accepted or image.previous is None or date > image.previous):
        return answer
    # And the first reading can be of the scan before.
    if state in ("PENDING", "IN_PROGRESS", "COMPLETE") or (image.accepted and image.reads == 1):
        return FailureReason.TIMEOUT
    unsupported = state == "UNSUPPORTED_IMAGE"
    raise ScanFailed(FailureReason.IMAGE_NOT_SUPPORTED if unsupported else FailureReason.SCAN_FAILED)


def _wait(ecr: Any, images: list[_Image], runtime: send.Runtime) -> dict[str, Any]:
    deadline = runtime.clock() + WAIT_SECONDS
    results: dict[str, Any] = {}
    waiting: dict[str, FailureReason] = {}
    for _ in range(WAIT_SECONDS // POLL_SECONDS + 1):
        for image in images:
            if image.name in results:
                continue
            found = _look(ecr, image)
            if isinstance(found, FailureReason):
                waiting[image.name] = found
            else:
                results[image.name] = found
                waiting.pop(image.name, None)
        if not waiting or runtime.clock() >= deadline:
            break
        runtime.sleep(POLL_SECONDS)
    if waiting:
        raise ScanFailed(next(iter(waiting.values())))
    return results


def _rows(ecr: Any, image: _Image, answer: Any, spare: Iterator[int]) -> list[Any]:
    """Every row of one result, from its first page; `spare` has the pages that all the images may still read."""
    date, counts = _date(answer), answer["imageScanFindings"].get("findingSeverityCounts")
    rows: list[Any] = []
    while True:
        rows += answer.get("imageScanFindings", {}).get("findings", [])
        if _date(answer) != date:
            raise ScanFailed(FailureReason.INCOMPLETE_RESULT)
        if not answer.get("nextToken"):
            break
        if next(spare, None) is None:
            raise ScanFailed(FailureReason.INCOMPLETE_RESULT)
        answer = _findings(ecr, image, answer["nextToken"])
    if counts is None or len(rows) != sum(counts.values()):
        raise ScanFailed(FailureReason.INCOMPLETE_RESULT)
    return rows


def _joined(name: str, rows: list[Any]) -> list[dict[str, Any]]:
    """One finding for each package and identifier: its versions together and the highest severity."""
    found: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    for row in rows:
        attributes = {attribute["key"]: attribute.get("value") for attribute in row.get("attributes", [])}
        package, version = attributes.get("package_name") or None, attributes.get("package_version")
        level = row.get("severity", "UNDEFINED")
        severity = None if level == "UNDEFINED" else level.lower()
        new = {"image": name, "package": package, "id": row.get("name"), "severity": severity}
        one = found.setdefault((package, row.get("name")), new | {"versions": [], "rows": 0})
        one["rows"] += 1
        if version and version not in one["versions"]:
            one["versions"].append(version)
        # An unknown severity ranks above all, so that it is not lost and the report is refused.
        one["severity"] = min(one["severity"], severity, key=lambda level: _RANKS.get(level, -1))
    return list(found.values())


def _read(ecr: Any, names: list[str], commits: list[str], runtime: send.Runtime, now: Callable[[], datetime]) -> bytes:
    # Every image is found before the first scan starts, so that a missing one does not spend the scan of the others.
    images = [_current(ecr, name, commits) for name in names]
    for image in images:
        _start(ecr, image)
    results = _wait(ecr, images, runtime)
    spare = iter(range(MAX_FINDING_PAGES - len(images)))
    listed, findings = list[dict[str, Any]](), list[dict[str, Any]]()
    for image in images:
        date = cast(datetime, _date(results[image.name]))
        if now() - date > MAX_AGE:
            raise ScanFailed(FailureReason.OLD_RESULT)
        rows = _rows(ecr, image, results[image.name], spare)
        scanned_at = date.astimezone(UTC).isoformat()
        described = {"name": image.name, "commit": image.commit, "digest": image.digest}
        listed.append(described | {"scanned_at": scanned_at, "total": len(rows)})
        findings += _joined(image.name, rows)
    return report(Tool.ECR, IMAGE_TOOL_VERSION, {"images": listed, "findings": findings})


def _names(images: str) -> list[str]:
    """Only the exact text `none` is an empty list: a mistake or an unset value never closes findings."""
    if images == "none":
        return []
    names = images.split()
    if not names or "none" in names or len(set(names)) != len(names):
        raise ScanFailed(FailureReason.TOOL_ERROR)
    if len(names) > MAX_IMAGES:
        raise ScanFailed(FailureReason.TOO_LARGE)
    try:
        for name in names:
            _NAME.check(name, "images[].name")
    except ShapeError:
        raise ScanFailed(FailureReason.TOOL_ERROR) from None
    return names


def scan(
    images: str,
    repository: Path,
    runtime: send.Runtime,
    *,
    connect: Connect | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> bytes:
    """`images` is the text of the input of the action."""
    names = _names(images)
    if not names:
        return report(Tool.ECR, IMAGE_TOOL_VERSION, {"images": [], "findings": []})
    # Without a handler, Python prints the warnings of these libraries, which can have a name of AWS.
    for library in ("boto3", "botocore", "urllib3"):
        logging.getLogger(library).addHandler(logging.NullHandler())
    commits = _commits(repository)
    ecr = _enter(runtime, connect or _client)
    try:
        data = _read(ecr, names, commits, runtime, now)
        parse_report(data, Tool.ECR)
    except ScanFailed:
        raise
    except ReportError as error:
        too_large = error.reason == FailureReason.TOO_LARGE
        raise ScanFailed(FailureReason.TOO_LARGE if too_large else FailureReason.INCOMPLETE_RESULT) from None
    except Exception:
        raise ScanFailed(FailureReason.REGISTRY_UNREADABLE) from None
    return data
