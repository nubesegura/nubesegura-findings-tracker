"""Local demonstration of stage 1 with fake data: no AWS account and no network.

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
from findings_tracker.adapters.summary_page import (  # noqa: E402
    PAGE_KEY,
    REPOSITORY_LABELS,
    STATUS_LABELS,
    S3SummaryPage,
)
from findings_tracker.application.severity import Advisory  # noqa: E402
from findings_tracker.application.summary import Overview, RepositorySummary  # noqa: E402
from findings_tracker.domain.identity import CheckovIdentity  # noqa: E402
from findings_tracker.domain.registry import load_registry  # noqa: E402
from findings_tracker.domain.report import AUDIENCE, ScanOrder, Tool, report_key  # noqa: E402
from services.ingest.app import build as build_ingest  # noqa: E402
from services.process.app import build as build_process  # noqa: E402

REGION, BUCKET, TABLE = "us-east-2", "demo-bucket", "demo-history"
OWNER_ID, TEST_ID = 900000, 900001
START = datetime(2030, 3, 1, 10, 0, tzinfo=UTC)
WORKFLOW = ".github/workflows/reception-test.yml"
# The finding that the story follows: a Checkov rule on one resource.
FOLLOWED = "AWS::S3::Bucket.SampleDataBucket"
GONE = "No longer reported"
# For each step: title, sample, open and reopened findings, no longer reported ones, state of the followed finding.
STORY = (
    ("A finding appears", "appeared", 6, 0, "Open"),
    ("The next scan still finds it", "kept", 6, 0, "Open"),
    ("The tools stop reporting some findings", "solved", 3, 3, GONE),
    ("They come back", "reopened", 6, 0, "Reopened"),
    ("Every scan fails: nothing is closed", "failed", 6, 0, "Reopened"),
)


class _NoDatabase:
    """The demonstration sends nothing out: no vulnerability is known."""

    def advisory(self, identifier: str) -> Advisory | None:
        return None


def _registry() -> dict[str, Any]:
    """An invented list: the test entry that sends, one repository that never sends and a private one."""
    workflows = {tool.value: WORKFLOW for tool in Tool}
    entry = {"visibility": "public", "workflows": workflows, "epoch": 1}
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


def _request(tool: Tool, sample: str, run: int) -> dict[str, Any]:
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
    body = gzip.compress((ROOT / f"samples/{tool}/{sample}.json").read_bytes())
    return {
        "requestContext": {"authorizer": {"jwt": {"claims": claims}}},
        "queryStringParameters": {"tool": tool.value},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def _check(found: RepositorySummary, opened: int, gone: int, followed: str) -> bool:
    """Print what the history holds now and compare it with what the step expects."""
    counts = Counter(STATUS_LABELS[listed.finding.status] for listed in found.findings)
    state = [
        STATUS_LABELS[listed.finding.status]
        for listed in found.findings
        if isinstance(listed.finding.identity, CheckovIdentity) and listed.finding.identity.resource == FOLLOWED
    ]
    now_open = counts["Open"] + counts["Reopened"]
    scans = ", ".join(f"{status.tool} {status.state.value}" for status in found.status.tools)
    print(f"  Scans: {scans}")
    label = REPOSITORY_LABELS[found.status.state]
    print(f"  demo-web is '{label}': {now_open} open, {counts[GONE]} no longer reported")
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
        "PRIVATE_REPOSITORY_NAMES": "{}",
    }
    s3, table = _create_cloud()
    store, history = S3ReportStore(s3, BUCKET), DynamoHistory(table, TABLE)
    page = S3SummaryPage(s3, BUCKET)
    now = START

    def clock() -> datetime:
        return now

    logs = io.StringIO()
    with contextlib.redirect_stdout(logs):
        ingest = build_ingest(environ, store, clock)
        process = build_process(environ, store, history, page, clock, _NoDatabase())
    overview = Overview(load_registry(registry_file.read_bytes()), history, page, {}, clock)
    passed = True
    for run, (title, sample, opened, gone, followed) in enumerate(STORY, start=1):
        now = START + timedelta(weeks=run - 1)
        print(f"\nStep {run}, {now:%d %b %Y}: {title}")
        answers = []
        with contextlib.redirect_stdout(logs):
            for tool in Tool:
                answers.append(ingest(_request(tool, sample, run))["statusCode"])
                key = report_key(f"T{TEST_ID}", tool, ScanOrder(1, run, 1))
                process({"Records": [{"s3": {"object": {"key": key}}}]})
        print(f"  Sent the '{sample}' samples of the 3 tools: answers {answers}")
        records = overview.collect(history.records()).repositories
        found = next(each for each in records if each.repository_id == TEST_ID)
        passed = _check(found, opened, gone, followed) and answers == [202] * len(Tool) and passed

    text = s3.get_object(Bucket=BUCKET, Key=PAGE_KEY)["Body"].read().decode()
    (folder / "latest.txt").write_text(text, encoding="utf-8", newline="\n")
    print(f"\n----- Final page ({PAGE_KEY}), FAKE DATA -----\n{text}----- End of the page -----")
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
    print(f"\nThe page is also in {folder / 'latest.txt'}")
    print("Result: every step gave what was expected." if passed else "Result: FAILED, see the steps above.")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
