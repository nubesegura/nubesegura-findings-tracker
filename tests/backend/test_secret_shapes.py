"""The second net of reception. Values with the shape of a secret are built here at run time, never written."""

import json
import secrets
import string
from pathlib import Path

import pytest

from findings_tracker.domain.report import Kind
from findings_tracker.domain.secret_shapes import looks_secret

ROOT = Path(__file__).parents[2]
ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + "234567"


def some(length: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def mixed(length: int) -> str:
    """Random, with the three classes of characters for sure."""
    return "aZ7" + "".join(secrets.SystemRandom().sample(ALNUM, length - 3))


def known_shapes() -> dict[str, str]:
    return {
        "cloud-key": "AKIA" + some(16, UPPER),
        "temporary-key": "ASIA" + some(16, UPPER),
        "github": "ghp_" + some(36),
        "github-fine": "github_pat_" + some(40),
        "gitlab": "glpat-" + some(20),
        "slack": "xox" + "b-" + some(24),
        "google": "AIza" + some(35),
        "stripe": "sk_" + "live_" + some(24),
        "npm": "npm_" + some(36),
        "sk": "sk-" + some(40),
        "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
        "jwt": ".".join(("eyJ" + some(20), "eyJ" + some(30), some(40))),
        "url": "postgres://app:" + some(8) + "@db.example.com/x",
        "account-key": "AccountKey=" + some(60),
    }


@pytest.mark.parametrize("kind", [Kind.TEXT, Kind.IDENTIFIER, Kind.PATH])
@pytest.mark.parametrize("name", list(known_shapes()))
def test_a_known_shape_is_found_in_any_text(name: str, kind: Kind) -> None:
    assert looks_secret(f"example/{known_shapes()[name]}", kind)
    assert looks_secret(f"value is {known_shapes()[name]} here", kind)


def test_a_long_random_text_is_found_only_in_a_free_text() -> None:
    value = f"Ensure {mixed(40)} is set"

    assert looks_secret(value, Kind.TEXT)
    assert not looks_secret(value, Kind.IDENTIFIER)
    assert not looks_secret(value, Kind.PATH)


def pilot_names() -> list[str]:
    listed = json.loads((ROOT / "config/repositories.json").read_bytes())["repositories"]
    return [entry["name"] for entry in listed if "name" in entry]


@pytest.mark.parametrize(
    "text",
    [
        *pilot_names(),
        "0123456789abcdef0123456789abcdef01234567",
        "SC-AWS-DYNAMODB-POINT-IN-TIME-RECOVERY-001",
        "Ensure DynamoDB PointInTimeRecoverySpecification is enabled",
        "Ensure the AWSLambdaBasicExecutionRole is not used with Python3.14",
        "Ensure tb-useast2-fndtrack-history-org has SSE-KMS (aws:kms) on AWS::S3::Bucket.SampleLogsBucket2",
        "src/backend/services/ingest/handler.py",
        "templates/task-definition-ApplicationLoadBalancer2023Configuration.yaml",
        "AWS::Serverless::Function.ReceptionFunctionOfTheFindingsTracker2",
        "aws-secretsmanager-caching-client-python3",
    ],
)
def test_normal_names_are_not_taken_for_secrets(text: str) -> None:
    for kind in Kind:
        assert not looks_secret(text, kind)
