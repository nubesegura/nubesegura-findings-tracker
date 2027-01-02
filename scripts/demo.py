"""Local demonstration with fake data: no AWS account and no network.

The samples of `samples/` go through the real code: the reception (`ingest`) with the claims of a test entry, then the
processing (`process`), over the S3 and DynamoDB that moto keeps in memory. The clock is fixed. It exits with 0 only
when every step gave what was expected.

Run it from the repository root: .venv/bin/python scripts/demo.py
"""

import base64
import contextlib
import gzip
import io
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src/backend")]

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from findings_tracker.adapters.history_table import DynamoHistory  # noqa: E402
from findings_tracker.adapters.report_store import S3ReportStore  # noqa: E402
from findings_tracker.application.process import Stream  # noqa: E402
from findings_tracker.application.read_state import status_of  # noqa: E402
from findings_tracker.application.severity import Advisory  # noqa: E402
from findings_tracker.domain.history import Finding, Status  # noqa: E402
from findings_tracker.domain.identity import CheckovIdentity  # noqa: E402
from findings_tracker.domain.registry import load_registry  # noqa: E402
from findings_tracker.domain.report import AUDIENCE, ScanOrder, Tool, report_key  # noqa: E402
from findings_tracker.domain.repository_state import RepositoryStatus  # noqa: E402
from services.ingest.app import build as build_ingest  # noqa: E402
from services.process.app import build as build_process  # noqa: E402

REGION, BUCKET, TABLE = "us-east-2", "demo-bucket", "demo-history"
OWNER_ID, TEST_ID = 900000, 900001
START = datetime(2030, 3, 1, 10, 0, tzinfo=UTC)
WORKFLOW = ".github/workflows/reception-test.yml"
# The finding that the story follows: a Checkov rule on one resource.
FOLLOWED = "AWS::S3::Bucket.SampleDataBucket"
GONE = "No longer reported"
STATUS_LABELS = {Status.OPEN: "Open", Status.REOPENED: "Reopened", Status.SOLVED: GONE}
# For each step: title, sample, open and reopened findings, no longer reported ones, state of the followed finding.
STORY = (
    ("A finding appears", "appeared", 8, 0, "Open"),
    ("The next scan still finds it", "kept", 8, 0, "Open"),
    ("The tools stop reporting some findings", "solved", 4, 4, GONE),
    ("They come back", "reopened", 8, 0, "Reopened"),
    ("Every scan fails: nothing is closed", "failed", 8, 0, "Reopened"),
)


class _NoDatabase:
    """The demonstration sends nothing out: no vulnerability is known."""

    def advisory(self, identifier: str) -> Advisory | None:
        return None


def _registry() -> dict[str, Any]:
    """An invented list: the test entry that sends, one repository that never sends and a private one."""
    workflows = {tool.value: WORKFLOW for tool in Tool}
    entry = {"visibility": "public", "branch": "main", "workflows": workflows, "epoch": 1}
    test = {"repository_id": TEST_ID, "name": "demo-web", "test": True, "test_until": "2030-12-31"}
    quiet = {"repository_id": 900002, "name": "demo-tools"}
    private = {"repository_id": 900003, "visibility": "private"}
    return {"repository_owner_id": OWNER_ID, "repositories": [entry | test, entry | quiet, entry | private]}


def _create_cloud() -> tuple[Any, Any]:
    s3, table = boto3.client("s3"), boto3.client("dynamodb")
    s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    table.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in ("PK", "SK")],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
    )
    return s3, table


def _sample(tool: Tool, sample: str, now: datetime) -> bytes:
    """A sample of `samples/`; the scans of its images, when it lists any, are made those of a moment ago."""
    data = (ROOT / f"samples/{tool}/{sample}.json").read_bytes()
    report = json.loads(data)
    if "images" not in report:
        return data
    for image in report["images"]:
        image["scanned_at"] = (now - timedelta(minutes=5)).isoformat()
    return json.dumps(report).encode()


def _request(tool: Tool, sample: str, run: int, now: datetime) -> dict[str, Any]:
    claims = {
        "aud": AUDIENCE,
        "repository_owner_id": str(OWNER_ID),
        "repository_id": str(TEST_ID),
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "event_name": "workflow_dispatch",
        "workflow_ref": f"demo-owner/demo-web/{WORKFLOW}@refs/heads/main",
        "sha": f"{run:040x}",
        "run_id": str(1000 + run),
        "run_number": str(run),
        "run_attempt": "1",
    }
    body = gzip.compress(_sample(tool, sample, now))
    return {
        "requestContext": {"authorizer": {"jwt": {"claims": claims}}},
        "queryStringParameters": {"tool": tool.value},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def _check(found: RepositoryStatus, findings: list[Finding], opened: int, gone: int, followed: str) -> bool:
    """Print what the history holds now and compare it with what the step expects."""
    counts = Counter(STATUS_LABELS[finding.status] for finding in findings)
    state = [
        STATUS_LABELS[finding.status]
        for finding in findings
        if isinstance(finding.identity, CheckovIdentity) and finding.identity.resource == FOLLOWED
    ]
    now_open = counts["Open"] + counts["Reopened"]
    scans = ", ".join(f"{status.tool} {status.state.value}" for status in found.tools)
    print(f"  Scans: {scans}")
    print(f"  demo-web is '{found.state.value}': {now_open} open, {counts[GONE]} no longer reported")
    print(f"  Followed finding (Checkov, {FOLLOWED}): {', '.join(state) or 'missing'}")
    passed = (now_open, counts[GONE], state) == (opened, gone, [followed])
    print("  OK" if passed else f"  FAILED: expected {opened} open, {gone} no longer reported, {followed}")
    return passed


def run_story(folder: Path) -> bool:
    registry_file = folder / "repositories.json"
    registry_file.write_text(json.dumps(_registry()), encoding="utf-8")
    environ = {
        "REPORTS_BUCKET": BUCKET,
        "HISTORY_TABLE": TABLE,
        "REGISTRY_FILE": str(registry_file),
    }
    s3, table = _create_cloud()
    store, history = S3ReportStore(s3, BUCKET), DynamoHistory(table, TABLE)
    now = START

    def clock() -> datetime:
        return now

    logs = io.StringIO()
    with contextlib.redirect_stdout(logs):
        ingest = build_ingest(environ, store, clock)
        process = build_process(environ, store, history, clock, _NoDatabase())
    registry = load_registry(registry_file.read_bytes())
    followed_repository = next(each for each in registry.repositories if each.repository_id == TEST_ID)
    passed = True
    for run, (title, sample, opened, gone, followed) in enumerate(STORY, start=1):
        now = START + timedelta(weeks=run - 1)
        print(f"\nStep {run}, {now:%d %b %Y}: {title}")
        answers = []
        with contextlib.redirect_stdout(logs):
            for tool in Tool:
                answers.append(ingest(_request(tool, sample, run, now))["statusCode"])
                key = report_key(f"T{TEST_ID}", tool, ScanOrder(1, run, 1))
                process({"Records": [{"s3": {"object": {"key": key}}}]})
        print(f"  Sent the '{sample}' samples of the {len(Tool)} tools: answers {answers}")
        status = status_of(followed_repository, history.records(), now)
        streams = [Stream(followed_repository.stream_key, tool) for tool in Tool]
        findings = [item.finding for stream in streams for item in history.read(stream).findings]
        passed = _check(status, findings, opened, gone, followed) and answers == [202] * len(Tool) and passed
    return passed


def main() -> int:
    # moto answers every call; these values only keep the client away from any real profile.
    os.environ.pop("AWS_PROFILE", None)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        os.environ[name] = "demo"
    os.environ["AWS_DEFAULT_REGION"] = REGION
    folder = Path(tempfile.mkdtemp(prefix="findings-demo-"))
    print("Findings tracker, local demonstration. ALL DATA IS FAKE. No AWS account, no network.")
    with mock_aws():
        passed = run_story(folder)
    print("Result: every step gave what was expected." if passed else "Result: FAILED, see the steps above.")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
