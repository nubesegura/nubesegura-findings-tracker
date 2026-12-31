"""Rules of the core stack that no linter knows: design section 8, retention, limits and outputs."""

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
from cfnlint.decode import decode  # type: ignore[import-untyped]

ROOT = Path(__file__).parents[1]
TEMPLATE, ERRORS = decode(str(ROOT / "templates" / "core.yaml"))
RESOURCES = TEMPLATE["Resources"]
ACCOUNT = "<account>"
ROLES = f"arn:aws:iam::{ACCOUNT}:role/"
BUCKET = f"arn:aws:s3:::bckt-useast2-fndtrack-reports-{ACCOUNT}-org"
TABLE = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/tb-useast2-fndtrack-history-org"
EXCEPTIONS = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/tb-useast2-fndtrack-exceptions-org"
VALUES = {
    "AWS::Partition": "aws",
    "AWS::Region": "us-east-2",
    "AWS::AccountId": ACCOUNT,
    "BreakGlassRoleName": "break-glass",
    "ReportsBucket.Arn": BUCKET,
    "ProcessDeadLetterQueue.Arn": "queue",
    "AWS::URLSuffix": "amazonaws.com",
    "SechubDeadLetterQueue.Arn": "sechub-queue",
    "SechubLogGroup.Arn": "sechub-logs",
    "SechubFunction.Arn": "sechub-function",
    "SechubScheduleGroup.Arn": "group",
}
PRINCIPALS = {
    **{
        name: f"{ROLES}iamr-useast2-fndtrack-{name}-org"
        for name in ("ingest", "process", "state", "findings", "report", "exceptions", "pipeline", "sechub")
    },
    "breakglass": f"{ROLES}break-glass",
    "secops": f"{ROLES}aws-reserved/sso.amazonaws.com/us-east-2/AWSReservedSSO_SecOps_0123456789abcdef",
    "admin": f"{ROLES}aws-reserved/sso.amazonaws.com/us-east-2/AWSReservedSSO_SampleAdmin_0123456789abcdef",
    "reader": f"{ROLES}aws-reserved/sso.amazonaws.com/us-east-2/AWSReservedSSO_SampleReader_0123456789abcdef",
    "deploy": f"{ROLES}iamr-useast2-sample-deploy-org",
}


def resolve(node: Any) -> Any:
    """The intrinsic functions that the policies use."""
    if isinstance(node, list):
        return [resolve(item) for item in node]
    if not isinstance(node, dict):
        return node
    if list(node) == ["Ref"]:
        return VALUES[node["Ref"]]
    if list(node) == ["Fn::GetAtt"]:
        return VALUES[".".join(node["Fn::GetAtt"])]
    if list(node) == ["Fn::Join"]:
        separator, items = node["Fn::Join"]
        return separator.join(resolve(items))
    if list(node) == ["Fn::Split"]:
        separator, text = node["Fn::Split"]
        return resolve(text).split(separator)
    if list(node) == ["Fn::Sub"]:
        argument = node["Fn::Sub"]
        text, local = (argument, {}) if isinstance(argument, str) else argument
        names = VALUES | {key: resolve(value) for key, value in local.items()}
        return re.sub(r"\$\{([^}]+)\}", lambda match: str(names[match[1]]), text)
    return {key: resolve(value) for key, value in node.items()}


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


BUCKET_POLICY = resolve(RESOURCES["ReportsBucketPolicy"]["Properties"]["PolicyDocument"])["Statement"]
TABLE_POLICY = resolve(RESOURCES["HistoryTable"]["Properties"]["ResourcePolicy"]["PolicyDocument"])["Statement"]


def holds(condition: dict[str, Any], context: dict[str, str]) -> bool:
    for operator, entries in condition.items():
        for key, expected in entries.items():
            value = context.get(key)
            if operator == "ArnNotEquals":
                result = value not in as_list(expected)
            elif operator == "ArnEquals":
                result = value in as_list(expected)
            elif operator == "Null":
                result = (value is None) == (expected == "true")
            elif operator == "Bool":
                result = value == expected
            else:
                assert operator == "ForAnyValue:StringNotEquals", operator
                result = value is not None and value not in as_list(expected)
            if not result:
                return False
    return True


def denied(policy: list[dict[str, Any]], who: str, action: str, resource: str, **context: str) -> bool:
    request = {"aws:PrincipalArn": PRINCIPALS[who], "aws:SecureTransport": "true"} | context
    return any(
        statement["Effect"] == "Deny"
        and any(fnmatchcase(action, pattern) for pattern in as_list(statement["Action"]))
        and any(fnmatchcase(resource, pattern) for pattern in as_list(statement["Resource"]))
        and holds(statement.get("Condition", {}), request)
        for statement in policy
    )


# Design section 8, row by row: who is not denied. Everybody else is.
OBJECT_ACCESS = {
    ("s3:GetObject", "reports"): {"process", "report", "breakglass"},
    ("s3:PutObject", "reports"): {"ingest"},
    ("s3:GetObject", "summary"): {"breakglass"},
    ("s3:PutObject", "summary"): set(),
    ("s3:DeleteObject", "reports"): set(),
    ("s3:DeleteObject", "summary"): set(),
    ("s3:ReplicateObject", "reports"): set(),
    ("s3:ReplicateDelete", "reports"): set(),
    ("s3:GetObject", "audit"): {"findings", "breakglass"},
    ("s3:PutObject", "audit"): {"exceptions"},
    ("s3:DeleteObject", "audit"): set(),
    ("s3:ReplicateObject", "audit"): set(),
    ("s3:ReplicateDelete", "audit"): set(),
}


@pytest.mark.parametrize(("action", "prefix"), OBJECT_ACCESS)
def test_bucket_access(action: str, prefix: str) -> None:
    for suffix in ("", "Version") if action in ("s3:GetObject", "s3:DeleteObject") else ("",):
        allowed = {
            who
            for who in PRINCIPALS
            if not denied(BUCKET_POLICY, who, action + suffix, f"{BUCKET}/{prefix}/x", **{"s3:if-none-match": "*"})
        }
        assert allowed == OBJECT_ACCESS[action, prefix]


def test_bucket_refuses_overwrites_plain_http_and_other_paths() -> None:
    assert denied(BUCKET_POLICY, "ingest", "s3:PutObject", f"{BUCKET}/reports/x")
    assert denied(BUCKET_POLICY, "exceptions", "s3:PutObject", f"{BUCKET}/audit/x")
    assert denied(BUCKET_POLICY, "breakglass", "s3:ListBucket", BUCKET, **{"aws:SecureTransport": "false"})
    assert denied(BUCKET_POLICY, "reader", "s3:GetObject", f"{BUCKET}/other/x")
    allow = [statement for statement in BUCKET_POLICY if statement["Effect"] == "Allow"]
    assert not allow


READS = {"process", "state", "findings", "report", "breakglass"}
# One entry for each group of actions with the same readers or writers.
TABLE_ROWS: list[tuple[str, set[str]]] = [
    ("GetItem", READS),
    ("Query", READS - {"report"} | {"exceptions"}),
    ("BatchGetItem", {"findings", "breakglass"}),
    ("ConditionCheckItem", {"process", "breakglass"}),
    ("Scan PartiQLSelect SearchVectors", {"breakglass"}),
    ("PutItem", {"process"}),
    ("UpdateItem PartiQLInsert PartiQLUpdate PartiQLDelete DeleteItem BatchWriteItem", set()),
    ("CreateBackup ExportTableToPointInTime RestoreTableToPointInTime", {"breakglass"}),
    ("EnableKinesisStreamingDestination", {"breakglass"}),
]
TABLE_ACCESS = {action: allowed for actions, allowed in TABLE_ROWS for action in actions.split()}


@pytest.mark.parametrize("action", TABLE_ACCESS)
def test_table_access(action: str) -> None:
    for resource in (TABLE, f"{TABLE}/index/gsi1"):
        allowed = {who for who in PRINCIPALS if not denied(TABLE_POLICY, who, f"dynamodb:{action}", resource)}
        assert allowed == TABLE_ACCESS[action]


def test_state_reads_only_its_partition() -> None:
    def refused(key: str) -> bool:
        return denied(TABLE_POLICY, "state", "dynamodb:Query", TABLE, **{"dynamodb:LeadingKeys": key})

    assert refused("S#1#checkov") and not refused("STATE") and not refused("ACTIVE")
    other = {"dynamodb:LeadingKeys": "SOLVED"}
    assert denied(TABLE_POLICY, "exceptions", "dynamodb:Query", f"{TABLE}/index/gsi1", **other)


def test_denials_leave_the_management_of_the_resources() -> None:
    table = ("DescribeTable", "UpdateTable", "DeleteTable", "PutResourcePolicy", "DeleteResourcePolicy")
    for action in table:
        assert not denied(TABLE_POLICY, "deploy", f"dynamodb:{action}", TABLE)
    bucket = ("PutBucketPolicy", "DeleteBucketPolicy", "PutObjectLockConfiguration", "DeleteBucket", "ListBucket")
    for action in bucket:
        assert not denied(BUCKET_POLICY, "deploy", f"s3:{action}", BUCKET)


def test_roles_are_bounded_and_least_privilege() -> None:
    roles = [item["Properties"] for item in RESOURCES.values() if item["Type"] == "AWS::IAM::Role"]
    assert len(roles) == 5
    for role in roles:
        assert resolve(role["PermissionsBoundary"]).endswith("policy/iamp-useast2-baseline-infraboundary-org")
        assert "ManagedPolicyArns" not in role
    actions = {
        name: sorted(
            action
            for statement in RESOURCES[name]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
            for action in as_list(statement["Action"])
            if not action.startswith("logs:")
        )
        for name in ("IngestRole", "ProcessRole")
    }
    assert actions["IngestRole"] == ["s3:PutObject"]
    assert actions["ProcessRole"] == [
        "dynamodb:ConditionCheckItem",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:Query",
        "s3:GetObject",
        "sqs:SendMessage",
    ]


def test_data_is_retained() -> None:
    for name in (
        "HistoryTable",
        "ExceptionsTable",
        "SechubTable",
        "SechubLogGroup",
        "ReportsBucket",
        "AccessLogBucket",
        "ReportsBucketPolicy",
        "AccessLogBucketPolicy",
    ):
        assert RESOURCES[name]["DeletionPolicy"] == "RetainExceptOnCreate"
        assert RESOURCES[name]["UpdateReplacePolicy"] == "Retain"
    table = RESOURCES["HistoryTable"]["Properties"]
    assert table["DeletionProtectionEnabled"]
    assert table["PointInTimeRecoverySpecification"]["RecoveryPeriodInDays"] == 35

    rules = RESOURCES["ReportsBucket"]["Properties"]["LifecycleConfiguration"]["Rules"]
    assert [(r.get("Prefix"), r.get("ExpirationInDays")) for r in rules] == [
        ("reports/", 365),
        ("summary/", 1),
        ("audit/", 365),
        (None, None),
    ]
    assert rules[3]["NoncurrentVersionExpiration"]["NoncurrentDays"] == 1
    logs = [r["Properties"] for r in RESOURCES.values() if r["Type"] == "AWS::Logs::LogGroup"]
    assert [group["RetentionInDays"] for group in logs] == [90, 90, 90, 90, 90]


def test_limits() -> None:
    settings = RESOURCES["IngestStage"]["Properties"]["DefaultRouteSettings"]
    assert settings == {"ThrottlingRateLimit": 2, "ThrottlingBurstLimit": 50}
    assert not any("ReservedConcurrentExecutions" in r.get("Properties", {}) for r in RESOURCES.values())
    assert RESOURCES["ProcessFunction"]["Properties"]["EventInvokeConfig"]["MaximumRetryAttempts"] == 2
    charged = ("AWS::KMS::Key", "AWS::EC2::", "AWS::SecretsManager::", "AWS::WAFv2::")
    assert not [r["Type"] for r in RESOURCES.values() if r["Type"].startswith(charged)]


def test_private_values_and_outputs() -> None:
    parameters = TEMPLATE["Parameters"]
    private = {"AlertEmail", "BreakGlassRoleName"}
    assert all(parameters[name]["NoEcho"] and "Default" not in parameters[name] for name in private)
    # The same file holds the public values of the portal and edge stacks.
    assert set(parameters) - private <= set(json.loads((ROOT / "parameters" / "org.json").read_text()))
    assert set(TEMPLATE["Outputs"]) == {"ReceptionUrl"}
    text = json.dumps(TEMPLATE["Outputs"])
    assert not any(word in text for word in ("Bucket", "Arn", "AccountId"))
    assert not ERRORS


def test_reception_failures_and_the_reach_of_the_roles() -> None:
    def properties(name: str) -> dict[str, Any]:
        return RESOURCES[name]["Properties"]  # type: ignore[no-any-return]

    assert properties("IngestRoute")["AuthorizationType"] == "JWT"
    assert properties("IngestRoute")["AuthorizerId"] == {"Ref": "IngestAuthorizer"}
    assert properties("IngestAuthorizer")["JwtConfiguration"] == {
        "Issuer": "https://token.actions.githubusercontent.com",
        "Audience": ["nubesegura-findings-tracker"],
    }
    queue = {"Fn::GetAtt": ["ProcessDeadLetterQueue", "Arn"]}
    assert properties("ProcessFunction")["DeadLetterQueue"] == {"Type": "SQS", "TargetArn": queue}
    alarms = [r["Properties"] for r in RESOURCES.values() if r["Type"] == "AWS::CloudWatch::Alarm"]
    assert [alarm.get("AlarmActions") for alarm in alarms] == [[{"Ref": "AlertTopic"}]] * 5
    errors = properties("ProcessErrorsAlarm")
    assert (errors["Namespace"], errors["MetricName"]) == ("AWS/Lambda", "Errors")
    assert errors["Dimensions"] == [{"Name": "FunctionName", "Value": {"Ref": "ProcessFunction"}}]
    assert (errors["Period"], errors["Threshold"], errors["TreatMissingData"]) == (300, 1, "notBreaching")

    # Every action of each role with what it reaches; the logs are its own group.
    reach = {}
    for name in ("IngestRole", "ProcessRole"):
        for statement in properties(name)["Policies"][0]["PolicyDocument"]["Statement"]:
            if statement["Sid"] != "OwnLogs":
                reach[name, statement["Sid"]] = as_list(resolve(statement["Resource"]))
    assert reach == {
        ("IngestRole", "CreateReports"): [f"{BUCKET}/reports/*"],
        ("ProcessRole", "ReadReports"): [f"{BUCKET}/reports/*"],
        ("ProcessRole", "History"): [TABLE, f"{TABLE}/index/*"],
        ("ProcessRole", "FailureQueue"): ["queue"],
    }


# Table of exceptions: who is not denied, by action. Everybody else is.
EXCEPTION_ROWS: list[tuple[str, set[str]]] = [
    ("Query", {"exceptions", "findings", "state", "pipeline", "breakglass"}),
    ("PutItem", {"exceptions"}),
    ("UpdateItem DeleteItem BatchWriteItem PartiQLInsert PartiQLUpdate PartiQLDelete", set()),
    ("GetItem BatchGetItem ConditionCheckItem Scan PartiQLSelect SearchVectors", {"breakglass"}),
    (
        "CreateBackup ExportTableToPointInTime RestoreTableToPointInTime EnableKinesisStreamingDestination",
        {"breakglass"},
    ),
]


@pytest.mark.parametrize(("actions", "expected"), EXCEPTION_ROWS)
def test_exceptions_table_access(actions: str, expected: set[str]) -> None:
    document = RESOURCES["ExceptionsTable"]["Properties"]["ResourcePolicy"]["PolicyDocument"]
    policy = resolve(document)["Statement"]
    assert {statement["Effect"] for statement in policy} == {"Deny"}
    # The table has no index: the policy names the table only.
    assert all(statement["Resource"] == [EXCEPTIONS] for statement in policy)
    for action in actions.split():
        assert {who for who in PRINCIPALS if not denied(policy, who, f"dynamodb:{action}", EXCEPTIONS)} == expected


def test_the_exceptions_table_is_created_last_and_kept() -> None:
    table = RESOURCES["ExceptionsTable"]
    last = ["ReportsBucketPolicy", "HistoryTable", "ProcessFunction", "IngestStage", "PipelineResourcePolicy"]
    assert table["DependsOn"] == last
    properties = table["Properties"]
    assert properties["DeletionProtectionEnabled"] and properties["SSESpecification"] == {"SSEEnabled": True}
    assert properties["PointInTimeRecoverySpecification"]["RecoveryPeriodInDays"] == 35
    assert [key["AttributeName"] for key in properties["KeySchema"]] == ["PK", "SK"]
    assert not {"GlobalSecondaryIndexes", "TimeToLiveSpecification"} & set(properties)


def test_the_pipelines_ask_with_their_own_audience_and_only_read() -> None:
    def properties(name: str) -> dict[str, Any]:
        return RESOURCES[name]["Properties"]  # type: ignore[no-any-return]

    route = properties("PipelineRoute")
    assert (route["RouteKey"], route["AuthorizationType"]) == ("GET /v1/exceptions", "JWT")
    assert route["AuthorizerId"] == {"Ref": "PipelineAuthorizer"}
    jwt = properties("PipelineAuthorizer")["JwtConfiguration"]
    assert jwt["Audience"] == ["nubesegura-findings-tracker-exceptions"]
    assert jwt["Issuer"] == properties("IngestAuthorizer")["JwtConfiguration"]["Issuer"]
    stage = RESOURCES["IngestStage"]
    assert stage["DependsOn"] == ["IngestRoute", "PipelineRoute"]
    limit = {"ThrottlingRateLimit": 5, "ThrottlingBurstLimit": 50}
    assert stage["Properties"]["RouteSettings"] == {"GET /v1/exceptions": limit}

    statements = properties("PipelineRole")["Policies"][0]["PolicyDocument"]["Statement"]
    reach = {s["Sid"]: (s["Action"], resolve(s["Resource"])) for s in statements if s["Sid"] != "OwnLogs"}
    table = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/tb-useast2-fndtrack-exceptions-org"
    assert reach == {"ReadExceptions": ("dynamodb:Query", table)}
    assert resolve(properties("PipelineRole")["RoleName"]) == "iamr-useast2-fndtrack-pipeline-org"
    assert (properties("PipelineFunction")["MemorySize"], properties("PipelineFunction")["Timeout"]) == (256, 10)

    assert "PipelineFunction" not in json.dumps(
        [r for r in RESOURCES.values() if r["Type"] == "AWS::Lambda::Permission"]
    )
    allow, deny = properties("PipelineResourcePolicy")["PolicyDocument"]["Statement"]
    source = allow["Condition"]["ArnLike"]["aws:SourceArn"]
    assert source["Fn::Sub"].endswith("${IngestApi}/*/GET/v1/exceptions")
    assert (deny["Effect"], deny["Principal"]) == ("Deny", "*")
    assert deny["Condition"] == {"ArnNotLike": {"aws:SourceArn": source}}


SECHUB = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/tb-useast2-fndtrack-sechub-org"
SOURCE = f"arn:aws:s3:::bckt-useast2-findportal-reports-{ACCOUNT}-org"


def reach(role: str, source_on: bool) -> dict[str, tuple[Any, Any, Any]]:
    """Action, resource and condition of each statement of a role, with the source off or on."""
    found = {}
    for item in RESOURCES[role]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
        if "Fn::If" in item:
            item = item["Fn::If"][1 if source_on else 2]
        if item != {"Ref": "AWS::NoValue"}:
            condition = resolve(item.get("Condition"))
            found[item["Sid"]] = (as_list(item["Action"]), as_list(resolve(item["Resource"])), condition)
    return found


def test_the_source_off_gives_no_access_and_starts_nothing() -> None:
    parameter = TEMPLATE["Parameters"]["SecurityHubSource"]
    assert (parameter["Default"], parameter["AllowedValues"]) == ("off", ["off", "on"])
    assert TEMPLATE["Conditions"] == {"SecurityHubSourceOn": {"Fn::Equals": [{"Ref": "SecurityHubSource"}, "on"]}}
    only_on = {name for name, item in RESOURCES.items() if item.get("Condition") == "SecurityHubSourceOn"}
    assert only_on == {"SechubScheduleGroup", "SechubSchedule", "SchedulerRole", "SechubAlarm"}

    off = {
        "SechubHistory": (
            ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:ConditionCheckItem", "dynamodb:PutItem"],
            [SECHUB],
            None,
        ),
        "FailureQueue": (["sqs:SendMessage"], ["sechub-queue"], None),
        "OwnLogs": (["logs:CreateLogStream", "logs:PutLogEvents"], ["sechub-logs"], None),
    }
    assert reach("SechubRole", False) == off
    key = {
        "ForAnyValue:StringEquals": {"kms:ResourceAliases": "alias/kms-useast2-findportal-org"},
        "StringEquals": {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": SOURCE},
    }
    assert reach("SechubRole", True) == off | {
        "ReadSource": (["s3:GetObject"], [f"{SOURCE}/totals/latest.json", f"{SOURCE}/detail/*.json"], None),
        "DecryptSource": (["kms:Decrypt"], [f"arn:aws:kms:us-east-2:{ACCOUNT}:key/*"], key),
    }
    assert reach("SchedulerRole", True) == {
        "InvokeReader": (["lambda:InvokeFunction"], ["sechub-function"], None),
        "FailureQueue": (["sqs:SendMessage"], ["sechub-queue"], None),
    }
    trust = RESOURCES["SchedulerRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert resolve(trust["Condition"]) == {"StringEquals": {"aws:SourceAccount": ACCOUNT, "aws:SourceArn": "group"}}


# Table of Security Hub: who is not denied, by action. Everybody else is.
SECHUB_ROWS: list[tuple[str, set[str]]] = [
    ("GetItem Query", {"sechub", "findings", "breakglass"}),
    ("PutItem", {"sechub"}),
    ("ConditionCheckItem", {"sechub", "breakglass"}),
    ("UpdateItem DeleteItem BatchWriteItem PartiQLInsert PartiQLUpdate PartiQLDelete", set()),
    ("Scan BatchGetItem PartiQLSelect SearchVectors", {"breakglass"}),
    (
        "CreateBackup ExportTableToPointInTime RestoreTableToPointInTime EnableKinesisStreamingDestination",
        {"breakglass"},
    ),
]


@pytest.mark.parametrize(("actions", "expected"), SECHUB_ROWS)
def test_security_hub_table_access(actions: str, expected: set[str]) -> None:
    policy = resolve(RESOURCES["SechubTable"]["Properties"]["ResourcePolicy"]["PolicyDocument"])["Statement"]
    for action in actions.split():
        assert {who for who in PRINCIPALS if not denied(policy, who, f"dynamodb:{action}", SECHUB)} == expected


def test_the_reader_is_not_retried_and_its_failures_stay_ten_hours() -> None:
    reader = RESOURCES["SechubFunction"]["Properties"]
    assert reader["EventInvokeConfig"] == {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 3600}
    assert RESOURCES["SechubDeadLetterQueue"]["Properties"]["MessageRetentionPeriod"] == 36000
    assert RESOURCES["SechubSchedule"]["Properties"]["ScheduleExpression"] == "cron(50 11,12,17,23 * * ? *)"
