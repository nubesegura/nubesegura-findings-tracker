"""The deployment shows nothing private (check C13) and only main, through `infra`, reaches AWS."""

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).parents[1]
SHA = "a" * 40
PLAN = f"plan-{SHA}-7-1"
ACCOUNT = "1" * 12
SECRETS = {
    "ROLE_ARN": f"arn:aws:iam::{ACCOUNT}:role/deploy",
    "ALERT_EMAIL": "owner@example.com",
    "SECOPS_ROLE_SUFFIX": "0123456789abcdef",
    "BREAK_GLASS_ROLE_NAME": "hidden-break-glass",
    "PRIVATE_REPOSITORY_NAMES": '{"1":"hidden-repository"}',
    "SAML_METADATA_URL": "https://example.com/metadata",
    "IDENTITY_STORE_ID": "d-0123456789",
    "SECOPS_GROUP_ID": "11111111-2222-3333-4444-555555555555",
    "INSTANCE_KEY_ARN": f"arn:aws:kms:us-east-2:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555",
}
# One of each value of C13, plus the private parameters: the fake tools put all of them in every answer.
LEAKS = [
    ACCOUNT,
    "arn:aws:",
    "owner@example.com",
    "d-0123456789",
    "11111111-2222-3333-4444-555555555555",
    "hidden-bucket",
    "https://example.com/metadata",
    "0123456789abcdef",
    "hidden-break-glass",
    "hidden-repository",
]
# `aws`, `sam` and `gh`: an answer for each operation, and the leaks around it.
FAKE = """#!/usr/bin/env python3
import json, os, sys
args, leaks = sys.argv[1:], " ".join(json.loads(os.environ["LEAKS"]))
changes = [{"ResourceChange": c | {"PhysicalResourceId": leaks}} for c in json.loads(os.environ["CHANGES"])]
if args[0] == "api":
    answers = json.loads(os.environ["GH"])
    print(next(json.dumps(v) if k != "commits/main" else v for k, v in answers.items() if args[1].endswith(k)))
elif "get-distribution-config" in args:
    print(os.environ.get("ENABLED") or "True")
elif "describe-stacks" in args:
    stack = args[args.index("--stack-name") + 1]
    if stack.split("-")[-2] in os.environ.get("MISSING", "").split():
        sys.exit(f"An error occurred (ValidationError): Stack with id {stack} does not exist")
    print("UPDATE_COMPLETE")
elif "describe-change-set" in args:
    stack = args[args.index("--stack-name") + 1].split("-")[-2]
    status, reason = "CREATE_COMPLETE", leaks
    if stack in os.environ.get("UNCHANGED", "").split():
        status, reason = "FAILED", "The submitted information didn't contain changes."
    print(json.dumps({"Status": status, "ExecutionStatus": "AVAILABLE", "StatusReason": reason,
                      "Parameters": leaks, "Changes": changes}))
elif "get-parameter" in args:
    print("hidden-bucket")
else:
    print(leaks, file=sys.stderr)
    if "--output-template-file" in args:
        open(args[args.index("--output-template-file") + 1], "w").write(leaks)
    if os.environ.get("FAIL") in args:
        sys.exit("ValidationError: " + leaks)
"""


def change(name: Any, kind: str, action: str = "Modify", replacement: str = "False", *details: Any) -> Any:
    row = {"LogicalResourceId": name, "ResourceType": kind, "Action": action, "Details": list(details)}
    return row | ({"Replacement": replacement} if replacement else {})


def detail(name: str, recreation: str, evaluation: str = "Static") -> Any:
    target = {"Attribute": "Properties", "Name": name, "RequiresRecreation": recreation}
    return {"Target": target, "Evaluation": evaluation}


def run(
    tmp: Path,
    *arguments: str,
    changes: list[Any] | None = None,
    fail: str = "",
    gh: dict[str, Any] | None = None,
    extra: dict[str, str] | None = None,
) -> tuple[int, str]:
    """The exit code and what a person could read."""
    for tool in ("aws", "sam", "gh"):
        (tmp / tool).write_text(FAKE)
        (tmp / tool).chmod(0o755)
    changes = [change("IngestStage", "AWS::ApiGatewayV2::Stage")] if changes is None else changes
    env = (
        SECRETS
        | {
            "PATH": f"{tmp}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp),
            "CHANGES": json.dumps(changes),
            "GH": json.dumps(gh or {}),
            "GITHUB_REPOSITORY": "org/tracker",
            "GITHUB_STEP_SUMMARY": str(tmp / "summary"),
            "GITHUB_SHA": SHA,
            "GITHUB_RUN_NUMBER": "7",
            "GITHUB_RUN_ATTEMPT": "1",
            "LEAKS": json.dumps(LEAKS),
            "FAIL": fail,
        }
        | (extra or {})
    )
    script = ["bash", str(ROOT / "scripts/changesets.sh"), *arguments]
    result = subprocess.run(script, env=env, capture_output=True, text=True, timeout=60)  # noqa: S603
    summary = tmp / "summary"
    shown = result.stdout + result.stderr + (summary.read_text() if summary.exists() else "")
    return result.returncode, shown


def assert_nothing_private(shown: str) -> None:
    # The runner reads a mask command and never shows it.
    text = "\n".join(line for line in shown.splitlines() if not line.startswith("::add-mask::"))
    assert not [value for value in LEAKS if value in text], text


def test_the_mask_hides_every_private_value(tmp_path: Path) -> None:
    code, shown = run(tmp_path, "mask")

    masked = {line.removeprefix("::add-mask::") for line in shown.splitlines()}
    assert code == 0
    assert {ACCOUNT, "hidden-repository", "hidden-break-glass", "0123456789abcdef", "owner@example.com"} <= masked
    portal = ("SAML_METADATA_URL", "IDENTITY_STORE_ID", "SECOPS_GROUP_ID", "INSTANCE_KEY_ARN")
    assert {SECRETS[name] for name in portal} <= masked
    assert_nothing_private(shown)


def test_plan_and_apply_show_nothing_private_also_when_they_fail(tmp_path: Path) -> None:
    for arguments, fail in (
        (["plan"], ""),
        (["apply", PLAN], ""),
        (["plan"], "package"),
        (["apply", PLAN], "execute-change-set"),
    ):
        code, shown = run(tmp_path, *arguments, fail=fail)

        assert (code == 0) == (not fail), shown
        assert_nothing_private(shown)


TABLE = "AWS::DynamoDB::Table"
LOGS = "AWS::Logs::LogGroup"
PERMISSION = "AWS::Lambda::Permission"
REMOVED_TABLE = change("HistoryTable", TABLE, "Remove", "")


def test_a_replacement_or_the_loss_of_data_stops_both_steps(tmp_path: Path) -> None:
    for changes in (
        [REMOVED_TABLE],
        [change("UserPool", "AWS::Cognito::UserPool", "Remove", "")],
        [change("StateLogGroup", LOGS, "Remove", "")],
        [change("FindingsLogGroup", LOGS, "Remove", "")],
        [change("ReportLogGroup", LOGS, "Remove", "")],
        [change("Reports", "AWS::S3::Bucket", replacement="Conditional")],
        [change("Policy", "AWS::S3::BucketPolicy", "Remove", "")],
        [change("Queue", "AWS::SQS::Queue", replacement="True")],
        [change("IngestLogGroup", LOGS, "Remove", "")],
        [change("IngestAccessLogGroup", LOGS, "Remove", "")],
        [change("Permission", PERMISSION, "Modify", "Conditional", detail("FunctionName", "Always"))],
        [change("Permission", PERMISSION, replacement="Conditional")],
        # Fails closed: no changes, a row that jq cannot write before a deletion, and a row that bash cannot read.
        [],
        [change({"not": "text"}, "AWS::SQS::Queue"), REMOVED_TABLE],
        [change("Queue", "AWS::SQS::Queue", replacement="Maybe"), REMOVED_TABLE],
    ):
        for arguments in (["plan"], ["apply", PLAN]):
            code, shown = run(tmp_path, *arguments, changes=changes)

            assert code != 0 and "Stack deployed" not in shown and "Nothing was executed" not in shown, shown
            assert_nothing_private(shown)


def test_a_routine_change_runs_and_a_change_of_protection_is_marked(tmp_path: Path) -> None:
    dynamic = detail("FunctionName", "Always", "Dynamic")
    routine = change("Permission", PERMISSION, "Modify", "Conditional", dynamic)
    policy = change("HistoryTable", TABLE, "Modify", "False", detail("ResourcePolicy", "Never"))

    code, shown = run(tmp_path, "apply", PLAN, changes=[routine, policy])

    assert code == 0, shown
    for stack in ("useast2-fndtrack-core", "useast2-fndtrack-portal", "useast1-fndtrack-edge"):
        assert f"Stack deployed: stk-{stack}-org" in shown, shown
    assert "**CHECK: ResourcePolicy**" in shown and "CHECK before apply:** 1 " in shown, shown


def test_the_portal_waits_for_its_secrets_and_a_cut_site_is_not_enabled_again(tmp_path: Path) -> None:
    none = dict.fromkeys(("SAML_METADATA_URL", "IDENTITY_STORE_ID", "SECOPS_GROUP_ID", "INSTANCE_KEY_ARN"), "")
    missing = none | {"MISSING": "portal edge"}

    for arguments in (["plan"], ["apply", PLAN]):
        code, shown = run(tmp_path, *arguments, extra=missing)
        assert code == 0 and "fndtrack-portal-org" not in shown and "fndtrack-edge-org" not in shown, shown
    assert run(tmp_path, "plan", extra={"IDENTITY_STORE_ID": ""})[0] != 0
    assert run(tmp_path, "plan", extra=none)[0] != 0  # the portal stack exists

    code, shown = run(tmp_path, "apply", PLAN, extra={"ENABLED": "False"})
    assert code != 0 and "The site is disabled" in shown, shown
    assert "Stack deployed: stk-useast2-fndtrack-portal-org" not in shown, shown
    assert_nothing_private(shown)

    # Cut, with no change of the portal: core is executed and the site is left as it is.
    code, shown = run(tmp_path, "apply", PLAN, extra={"ENABLED": "False", "UNCHANGED": "portal edge"})
    assert code == 0 and "not published and not tested" in shown, shown
    assert "Stack deployed: stk-useast2-fndtrack-core-org" in shown and not (tmp_path / "outputs.json").exists()


def test_the_gates_reject(tmp_path: Path) -> None:
    for plan in ("plan-abc-7-1", f"plan-{SHA}-7", f"plan-{'b' * 40}-7-1", PLAN + ";id"):
        assert run(tmp_path, "require_plan_id", plan)[0] != 0, plan

    environment: dict[str, Any] = {
        "deployment_branch_policy": {"custom_branch_policies": True},
        "protection_rules": [{"type": "branch_policy"}],  # no required reviewer
        "can_admins_bypass": False,
    }
    main = {"name": "main", "type": "branch"}
    settings = {"environments/infra": environment, "deployment-branch-policies": {"branch_policies": [main]}}
    assert run(tmp_path, "guard", gh=settings)[0] == 0
    weak: list[dict[str, Any]] = [
        {"deployment_branch_policy": None},
        {"can_admins_bypass": True},
    ]
    for wrong in weak:
        assert run(tmp_path, "guard", gh=settings | {"environments/infra": environment | wrong})[0] != 0, wrong
    for branches in ([], [main, {"name": "v*", "type": "tag"}], [{"name": "dev"}]):
        answer = settings | {"deployment-branch-policies": {"branch_policies": branches}}
        assert run(tmp_path, "guard", gh=answer)[0] != 0, branches
    assert run(tmp_path, "guard")[0] != 0

    good: dict[str, Any] = {
        "event": "push",
        "head_repository": {"full_name": "org/tracker"},
        "head_branch": "main",
        "run_number": 7,
        "run_attempt": 1,
        "head_sha": SHA,
        "conclusion": "success",
    }

    def check(runs: list[Any], head: str = SHA) -> int:
        answers = {"commits/main": head, "per_page=50": {"workflow_runs": runs}}
        return run(tmp_path, "check_run", PLAN, gh=answers)[0]

    assert check([good]) == 0
    assert check([good], head="b" * 40) != 0
    assert check([good, good | {"run_number": 8}]) != 0
    others: list[dict[str, Any]] = [
        {"conclusion": "failure"},
        {"run_attempt": 2},
        {"head_sha": "b" * 40},
        {"event": "pull_request"},
        {"head_repository": {"full_name": "fork/tracker"}},
    ]
    for other in others:
        assert check([good | other]) != 0, other


def test_only_the_infra_jobs_of_main_reach_aws() -> None:
    flows: dict[str, Any] = {
        path.stem: yaml.safe_load(path.read_text()) for path in (ROOT / ".github/workflows").glob("*.yml")
    }
    for name, flow in flows.items():
        for job in flow["jobs"].values():
            # No other workflow names the environment, not even through an expression.
            environment = str(job.get("environment", ""))
            assert name in ("deploy", "apply") or not ("infra" in environment or "${{" in environment), name
            uses = " ".join(str(step.get("uses")) for step in job.get("steps", []))
            if "configure-aws-credentials" in uses:
                assert name in ("deploy", "apply") and job["environment"] == "infra"
            if name in ("deploy", "apply") and "id-token" in job["permissions"]:
                assert job["environment"] == "infra" and job["if"] == "github.ref == 'refs/heads/main'"
    # YAML reads the key "on" as true.
    assert set(flows["deploy"][True]) == {"push", "workflow_dispatch"}
    assert set(flows["apply"][True]) == {"workflow_dispatch"}
