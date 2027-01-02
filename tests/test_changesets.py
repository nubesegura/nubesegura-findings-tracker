"""The deployment shows nothing private (check C13) and only main, through `infra`, reaches AWS."""

import json
import os
import shutil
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
    "ROLE_ID": "AROA" + "X" * 17,
    "ALERT_EMAIL": "owner@example.com",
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
    asked = next((key for key in ("Outputs", "Parameters") if f"Stacks[0].{key}" in args), "")
    if not asked:
        print("UPDATE_COMPLETE")
    elif os.environ.get("FAIL") == asked:
        sys.exit("An error occurred (AccessDenied): " + leaks)
    else:
        print(os.environ.get(asked.upper()) or "null")
elif "create-change-set" in args:
    stack = args[args.index("--stack-name") + 1].split("-")[-2]
    values = open(args[args.index("--parameters") + 1].removeprefix("file://")).read()
    open(os.path.join(os.environ["RUNNER_TEMP"], f"{stack}.parameters"), "w").write(values)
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
    root: Path = ROOT,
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
    script = ["bash", str(root / "scripts/changesets.sh"), *arguments]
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
    assert {ACCOUNT, "hidden-repository", "hidden-break-glass", "owner@example.com"} <= masked
    portal = ("SAML_METADATA_URL", "IDENTITY_STORE_ID", "SECOPS_GROUP_ID", "INSTANCE_KEY_ARN")
    assert {SECRETS[name] for name in portal} <= masked
    assert_nothing_private(shown)


def test_the_mask_needs_the_unique_id_of_the_deploy_role(tmp_path: Path) -> None:
    role_id = SECRETS["ROLE_ID"]
    code, shown = run(tmp_path, "mask")
    assert code == 0 and {f"::add-mask::{role_id}", f"::add-mask::{role_id[:12]}"} <= set(shown.splitlines())

    # Missing, another kind of ID, too short, with the session name, in lower case.
    for wrong in ("", "AIDA" + "X" * 17, "AROA" + "X" * 11, role_id + ":session", role_id.lower()):
        code, shown = run(tmp_path, "mask", extra={"ROLE_ID": wrong})
        assert code != 0 and "The secret ROLE_ID is missing or is not" in shown, shown
        assert not wrong or wrong not in shown, shown


def test_plan_and_apply_show_nothing_private_also_when_they_fail(tmp_path: Path) -> None:
    for arguments, fail in (
        (["plan"], ""),
        (["apply", PLAN], ""),
        (["plan"], "package"),
        (["apply", PLAN], "execute-change-set"),
    ):
        # A plan past the first stage of the own address reads the deployed stage and the certificate.
        extra = {"PARAMETERS": deployed("both"), "OUTPUTS": CERTIFICATE}
        code, shown = run(tmp_path, *arguments, fail=fail, extra=extra)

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
        [change("ExceptionsLogGroup", LOGS, "Remove", "")],
        [change("PipelineLogGroup", LOGS, "Remove", "")],
        [change("SechubLogGroup", LOGS, "Remove", "")],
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


def test_the_whole_key_of_the_hooks_is_masked_and_passed_also_empty(tmp_path: Path) -> None:
    key = f"arn:aws:kms:us-east-2:{'2' * 12}:key/99999999-2222-3333-4444-555555555555"
    code, shown = run(tmp_path, "mask", extra={"HOOKS_TABLE_KEY_ARN": key})
    masked = {line.removeprefix("::add-mask::") for line in shown.splitlines()}
    assert code == 0 and {key, "2" * 12, key.rpartition("/")[2]} <= masked

    for value in ("", key):
        extra = {"PARAMETERS": deployed("own"), "OUTPUTS": CERTIFICATE, "HOOKS_TABLE_KEY_ARN": value}
        assert run(tmp_path, "plan", extra=extra)[0] == 0
        rows = json.loads((tmp_path / "portal.parameters").read_text())
        passed = {r["ParameterKey"]: r["ParameterValue"] for r in rows}
        assert (passed["HooksExceptions"], passed["HooksTableKeyArn"]) == ("write", value)


def at_stage(tmp: Path, stage: str) -> Path:
    """A copy of what `plan` reads, with that stage in the parameters."""
    root = tmp / stage
    root.mkdir(exist_ok=True)
    for part in ("scripts", "parameters", "templates"):
        shutil.copytree(ROOT / part, root / part, dirs_exist_ok=True)
    shutil.copy(ROOT / "samconfig.toml", root)
    values = json.loads((root / "parameters" / "org.json").read_text()) | {"SiteStage": stage}
    (root / "parameters" / "org.json").write_text(json.dumps(values))
    return root


def deployed(stage: str) -> str:
    return json.dumps([{"ParameterKey": "SiteStage", "ParameterValue": stage}])


ARN = f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/11111111-2222-3333-4444-555555555555"
CERTIFICATE = json.dumps([{"OutputKey": "SiteCertificateArn", "OutputValue": ARN}])


def test_the_site_never_skips_a_stage(tmp_path: Path) -> None:
    roots = {stage: at_stage(tmp_path, stage) for stage in ("prepare", "both", "own")}
    allowed = {"": ["prepare"], "prepare": ["prepare", "both"], "both": ["prepare", "both", "own"]}
    allowed["own"] = ["both", "own"]
    for now, steps in allowed.items():
        for stage, root in roots.items():
            extra = {"PARAMETERS": deployed(now) if now else "", "OUTPUTS": CERTIFICATE}
            code, shown = run(tmp_path, "plan", extra=extra, root=root)
            assert (code == 0) == (stage in steps), (now, stage, shown)
            assert_nothing_private(shown)
    missing = {"MISSING": "portal", "OUTPUTS": CERTIFICATE}
    assert run(tmp_path, "plan", extra=missing, root=roots["prepare"])[0] == 0
    assert run(tmp_path, "plan", extra=missing, root=roots["both"])[0] != 0
    code, shown = run(tmp_path, "plan", fail="Parameters", root=roots["prepare"])
    assert code != 0 and "stage of the portal stack cannot be read" in shown, shown
    assert_nothing_private(shown)


def test_the_portal_gets_the_certificate_of_the_edge_stack_or_stops(tmp_path: Path) -> None:
    prepare, both = at_stage(tmp_path, "prepare"), at_stage(tmp_path, "both")
    ready = {"PARAMETERS": deployed("prepare")}

    def passed() -> str:
        rows = json.loads((tmp_path / "portal.parameters").read_text())
        return str({r["ParameterKey"]: r["ParameterValue"] for r in rows}["SiteCertificateArn"])

    # prepare passes it empty, before and after the edge stack has the certificate.
    for outputs in ("", CERTIFICATE):
        assert run(tmp_path, "plan", extra={"OUTPUTS": outputs}, root=prepare)[0] == 0 and passed() == ""
    code, shown = run(tmp_path, "plan", extra=ready | {"OUTPUTS": CERTIFICATE}, root=both)
    assert code == 0 and passed() == ARN and f"::add-mask::{ARN}" in shown, shown
    assert_nothing_private(shown)
    for fail, extra in (("", {}), ("", {"MISSING": "edge"}), ("Outputs", {"OUTPUTS": CERTIFICATE})):
        code, shown = run(tmp_path, "plan", extra=ready | extra, fail=fail, root=both)
        assert code != 0 and "certificate of the site" in shown, shown
        assert_nothing_private(shown)
    for name, kind in (
        ("Distribution", "CloudFront::Distribution"),
        ("ApiDomain", "ApiGatewayV2::DomainName"),
        ("Api", "ApiGatewayV2::Api"),
        ("UserPoolClient", "Cognito::UserPoolClient"),
    ):
        assert run(tmp_path, "apply", PLAN, changes=[change(name, f"AWS::{kind}", "Remove", "")])[0] != 0, name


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
            # The mask step, with the role ID, runs before the sign-in.
            steps = job.get("steps", [])
            for index, step in enumerate(steps):
                if "configure-aws-credentials" in str(step.get("uses")):
                    assert any(
                        before.get("run") == "bash scripts/changesets.sh mask"
                        and before.get("env", {}).get("ROLE_ID") == "${{ secrets.ROLE_ID }}"
                        for before in steps[:index]
                    ), name
            if name in ("deploy", "apply") and "id-token" in job["permissions"]:
                assert job["environment"] == "infra" and job["if"] == "github.ref == 'refs/heads/main'"
    # YAML reads the key "on" as true.
    assert set(flows["deploy"][True]) == {"push", "workflow_dispatch"}
    assert set(flows["apply"][True]) == {"workflow_dispatch"}
