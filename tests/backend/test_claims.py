"""Who may send: one case for each claim of the token, missing and wrong."""

import json
from datetime import date
from typing import Any

import pytest

from findings_tracker.domain.claims import ClaimCode, ClaimError, Sender, authorize
from findings_tracker.domain.registry import Registry, load_registry
from findings_tracker.domain.report import ScanOrder, Tool

TODAY = date(2030, 1, 15)
WORKFLOW = ".github/workflows/findings-report.yml"


def registry() -> Registry:
    common = {"branch": "main", "workflows": {"gitleaks": WORKFLOW}}
    entry = common | {"visibility": "public", "name": "sample-repo", "epoch": 2}
    private = common | {"visibility": "private", "epoch": 1}
    test = entry | {"test": True, "test_until": "2030-01-15"}
    listed = [entry | {"repository_id": 11}, private | {"repository_id": 22}, test | {"repository_id": 33}]
    listed.append(entry | {"repository_id": 44, "branch": "develop"})
    return load_registry(json.dumps({"repository_owner_id": 7, "repositories": listed}).encode())


def claims(**changes: object) -> dict[str, object]:
    found: dict[str, object] = {
        "aud": "nubesegura-findings-tracker",
        "repository_owner_id": "7",
        "repository_id": "11",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "event_name": "push",
        "workflow_ref": f"sample-owner/sample-repo/{WORKFLOW}@refs/heads/main",
        "sha": "a" * 40,
        "run_id": "900",
        "run_number": "5",
        "run_attempt": "1",
    }
    return found | changes


def develop_claims(**changes: object) -> dict[str, object]:
    """The token of a run of `develop` of the repository registered in `develop`."""
    workflow_ref = f"sample-owner/sample-repo/{WORKFLOW}@refs/heads/develop"
    return claims(repository_id="44", ref="refs/heads/develop", workflow_ref=workflow_ref) | changes


def refusal(found: dict[str, object], tool: object = "gitleaks", today: date = TODAY) -> ClaimCode:
    with pytest.raises(ClaimError) as caught:
        authorize(found, tool, registry(), today)
    return caught.value.code


@pytest.mark.parametrize("event_name", ["push", "schedule", "workflow_dispatch"])
def test_a_listed_sender_gets_the_commit_and_the_order_from_the_token(event_name: str) -> None:
    sender = authorize(claims(event_name=event_name), "gitleaks", registry(), TODAY)

    expected = Sender(registry().repositories[0], Tool.GITLEAKS, "a" * 40, "900", ScanOrder(2, 5, 1))
    assert sender == expected


@pytest.mark.parametrize("name", list(claims()))
@pytest.mark.parametrize("value", [None, ""], ids=["missing", "empty"])
def test_every_claim_is_required(name: str, value: Any) -> None:
    found = claims()
    if value is None:
        del found[name]
    else:
        found[name] = value

    assert refusal(found) == ClaimCode.MISSING_CLAIM


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"aud": "nubesegura-findings-tracker-other"}, ClaimCode.BAD_AUDIENCE),
        ({"aud": "[nubesegura-findings-tracker]"}, ClaimCode.BAD_AUDIENCE),
        ({"aud": ["nubesegura-findings-tracker"]}, ClaimCode.BAD_CLAIM),
        ({"repository_owner_id": "8"}, ClaimCode.NOT_LISTED),
        ({"repository_owner_id": "7a"}, ClaimCode.BAD_CLAIM),
        ({"repository_id": "99"}, ClaimCode.NOT_LISTED),
        ({"repository_id": 11}, ClaimCode.BAD_CLAIM),
        ({"ref": "refs/heads/other"}, ClaimCode.BAD_REF),
        ({"ref": "refs/pull/1/merge"}, ClaimCode.BAD_REF),
        ({"ref_type": "tag"}, ClaimCode.BAD_REF),
        ({"event_name": "pull_request"}, ClaimCode.BAD_EVENT),
        ({"event_name": "pull_request_target"}, ClaimCode.BAD_EVENT),
        ({"event_name": "workflow_run"}, ClaimCode.BAD_EVENT),
        ({"workflow_ref": "o/r/.github/workflows/other.yml@refs/heads/main"}, ClaimCode.BAD_WORKFLOW),
        ({"workflow_ref": f"o/r/{WORKFLOW}@refs/heads/dev"}, ClaimCode.BAD_WORKFLOW),
        ({"workflow_ref": f"o/r/x/{WORKFLOW}@refs/heads/main"}, ClaimCode.BAD_WORKFLOW),
        ({"workflow_ref": f"{WORKFLOW}@refs/heads/main"}, ClaimCode.BAD_WORKFLOW),
        ({"sha": "A" * 40}, ClaimCode.BAD_CLAIM),
        ({"run_id": "-1"}, ClaimCode.BAD_CLAIM),
        ({"run_number": "1" * 11}, ClaimCode.BAD_CLAIM),
        ({"run_attempt": "10000"}, ClaimCode.BAD_CLAIM),
        ({"run_attempt": "\u0661"}, ClaimCode.BAD_CLAIM),
    ],
)
def test_a_wrong_claim_is_refused(change: dict[str, object], code: ClaimCode) -> None:
    assert refusal(claims(**change)) == code


def test_a_repository_registered_in_develop_sends_from_develop() -> None:
    sender = authorize(develop_claims(), "gitleaks", registry(), TODAY)

    assert (sender.repository.repository_id, sender.repository.branch) == (44, "develop")
    assert sender.order == ScanOrder(2, 5, 1)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"ref": "refs/heads/main"}, ClaimCode.BAD_REF),
        ({"ref": "refs/tags/develop", "ref_type": "tag"}, ClaimCode.BAD_REF),
        ({"ref_type": "tag"}, ClaimCode.BAD_REF),
        ({"ref": "refs/heads/develop/x"}, ClaimCode.BAD_REF),
        ({"ref": "refs/heads/Develop"}, ClaimCode.BAD_REF),
        ({"workflow_ref": f"o/r/{WORKFLOW}@refs/heads/main"}, ClaimCode.BAD_WORKFLOW),
        ({"workflow_ref": f"o/r/{WORKFLOW}@refs/tags/develop"}, ClaimCode.BAD_WORKFLOW),
        ({"workflow_ref": f"o/r/{WORKFLOW}@refs/heads/develop/x"}, ClaimCode.BAD_WORKFLOW),
    ],
)
def test_a_repository_registered_in_develop_refuses_any_other_ref(change: dict[str, object], code: ClaimCode) -> None:
    assert refusal(develop_claims(**change)) == code


def test_a_repository_registered_in_main_refuses_develop() -> None:
    workflow_ref = f"o/r/{WORKFLOW}@refs/heads/develop"

    assert refusal(claims(ref="refs/heads/develop", workflow_ref=workflow_ref)) == ClaimCode.BAD_REF
    assert refusal(claims(workflow_ref=workflow_ref)) == ClaimCode.BAD_WORKFLOW


@pytest.mark.parametrize("tool", [None, "", "checkov", "trivy", "gitleaks,gitleaks"])
def test_a_tool_that_is_not_registered_for_the_repository_is_refused(tool: object) -> None:
    assert refusal(claims(), tool) == ClaimCode.BAD_TOOL


def test_a_private_repository_is_matched_by_its_ids_the_path_and_the_ref() -> None:
    found = claims(repository_id="22", workflow_ref=f"any/name/{WORKFLOW}@refs/heads/main")

    assert authorize(found, "gitleaks", registry(), TODAY).repository.private


def test_the_test_sender_is_refused_after_its_last_day() -> None:
    found = claims(repository_id="33")

    assert authorize(found, "gitleaks", registry(), TODAY).repository.stream_key == "T33"
    assert refusal(found, today=date(2030, 1, 16)) == ClaimCode.NOT_LISTED
