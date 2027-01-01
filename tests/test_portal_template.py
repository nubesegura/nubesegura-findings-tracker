"""Rules of the portal and edge stacks that no linter knows: design sections 7, 8, 10 and 11.1."""

import json
import os
import shutil
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
from cfnlint.decode import decode  # type: ignore[import-untyped]

ROOT = Path(__file__).parents[1]
PORTAL, _ = decode(str(ROOT / "templates" / "portal.yaml"))
EDGE, _ = decode(str(ROOT / "templates" / "edge.yaml"))
CORE, _ = decode(str(ROOT / "templates" / "core.yaml"))
# Route -> function and the path of its invoke permission: `*` for a path parameter.
ROUTES = {
    "/api/state": ("State", "/api/state"),
    "/api/findings": ("Findings", "/api/findings"),
    "/api/findings/{id}": ("Findings", "/api/findings/*"),
    "/api/scans": ("Findings", "/api/scans"),
    "/api/scans/{repository_id}/{tool}/{order}/report": ("Report", "/api/scans/*/*/*/report"),
    "/api/exceptions": ("Findings", "/api/exceptions"),
    "/api/exceptions/{id}": ("Findings", "/api/exceptions/*"),
    "/api/exception-form": ("Findings", "/api/exception-form"),
    "/api/accounts": ("Findings", "/api/accounts"),
    "/api/failures": ("Findings", "/api/failures"),
    "/api/failures/{finding_id}": ("Findings", "/api/failures/*"),
}
# POST routes, all of the exceptions function, and the path of its resource policy.
WRITES = {
    "/api/exceptions/review": "/api/exceptions/review",
    "/api/exceptions": "/api/exceptions",
    "/api/exceptions/{id}/change": "/api/exceptions/*/change",
    "/api/exceptions/{id}/withdraw": "/api/exceptions/*/withdraw",
    "/api/marks": "/api/marks",
    "/api/marks/{id}/undo": "/api/marks/*/undo",
}


def properties(name: str, template: Any = PORTAL) -> dict[str, Any]:
    return template["Resources"][name]["Properties"]  # type: ignore[no-any-return]


HISTORY = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/tb-${R}-fndtrack-history-org"
EXCEPTIONS = HISTORY.replace("-history-", "-exceptions-")
BUCKET = "arn:${AWS::Partition}:s3:::bckt-${R}-fndtrack-reports-${AWS::AccountId}-org"
TOPIC = "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:sns-${R}-fndtrack-alerts-org"


def grants(role: str) -> dict[str, tuple[Any, Any, Any]]:
    """Action, resource and condition of each statement that is always given, by Sid."""

    def text(resource: Any) -> Any:
        return resource["Fn::Sub"][0] if isinstance(resource, dict) and "Fn::Sub" in resource else resource

    statements = properties(role)["Policies"][0]["PolicyDocument"]["Statement"]
    return {s["Sid"]: (s["Action"], text(s["Resource"]), s.get("Condition")) for s in statements if "Sid" in s}


def leading(*keys: str) -> dict[str, Any]:
    return {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": list(keys)}}


def of_type(kind: str) -> list[dict[str, Any]]:
    return [r["Properties"] for r in PORTAL["Resources"].values() if r["Type"] == kind]


def test_every_route_asks_for_a_token_of_the_pool() -> None:
    routes = of_type("AWS::ApiGatewayV2::Route")
    expected = [f"GET {path}" for path in ROUTES] + [f"POST {path}" for path in WRITES]
    assert sorted(route["RouteKey"] for route in routes) == sorted(expected)
    for route in routes:
        assert (route["AuthorizationType"], route["AuthorizerId"]) == ("JWT", {"Ref": "Authorizer"})
    assert properties("Authorizer")["JwtConfiguration"]["Audience"] == [{"Ref": "UserPoolClient"}]


def test_each_route_invokes_its_function_and_only_from_that_route() -> None:
    routes = {route["RouteKey"]: route["Target"] for route in of_type("AWS::ApiGatewayV2::Route")}
    permissions = [
        (p["FunctionName"]["Ref"], p["SourceArn"]["Fn::Sub"].split("${Api}/*/GET")[1])
        for p in of_type("AWS::Lambda::Permission")
        if p["Principal"] == "apigateway.amazonaws.com"
    ]
    assert sorted(permissions) == sorted((f"{function}Function", path) for function, path in ROUTES.values())
    for path, (function, _) in ROUTES.items():
        assert routes[f"GET {path}"] == {"Fn::Sub": f"integrations/${{{function}Integration}}"}
        uri = properties(f"{function}Integration")["IntegrationUri"]
        assert uri == {"Fn::GetAtt": [f"{function}Function", "Arn"]}


def test_findings_reads_the_table_and_report_one_scan_and_its_file() -> None:
    def statements(role: str) -> dict[str, Any]:
        document = properties(role)["Policies"][0]["PolicyDocument"]
        return {s["Sid"]: s for s in document["Statement"] if "Sid" in s and s["Sid"] != "OwnLogs"}

    def resources(statement: dict[str, Any]) -> list[str]:
        value = statement["Resource"]
        return [each["Fn::Sub"][0] for each in (value if isinstance(value, list) else [value])]

    table = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/tb-${R}-fndtrack-history-org"
    findings, report, state = statements("FindingsRole"), statements("ReportRole"), statements("StateRole")
    identity = {"GroupLookup", "InstanceKey"}
    history_sids = {"ReadHistory", "ReadItems", "ReadExceptions", "ReadAudit", "ListAudit"}
    assert set(findings) == identity | history_sids | {"ReadSechub"}
    assert set(report) == identity | {"ReadScan", "ReadReports"}
    assert all(findings[sid] == report[sid] == state[sid] for sid in identity)
    assert (findings["ReadHistory"]["Action"], findings["ReadItems"]["Action"]) == (
        "dynamodb:Query",
        "dynamodb:GetItem",
    )
    assert resources(findings["ReadHistory"]) == [table, f"{table}/index/gsi1"]
    assert resources(findings["ReadItems"]) == [table]
    assert (report["ReadScan"]["Action"], resources(report["ReadScan"])) == ("dynamodb:GetItem", [table])
    assert report["ReadScan"]["Condition"] == {
        "ForAllValues:StringLike": {"dynamodb:LeadingKeys": ["S#*"]},
        "Null": {"dynamodb:LeadingKeys": "false"},
    }
    bucket = "arn:${AWS::Partition}:s3:::bckt-${R}-fndtrack-reports-${AWS::AccountId}-org"
    assert report["ReadReports"]["Action"] == "s3:GetObject"
    assert resources(report["ReadReports"]) == [f"{bucket}/reports/*"]
    assert (findings["ReadAudit"]["Action"], resources(findings["ReadAudit"])) == (
        "s3:GetObject",
        [f"{bucket}/audit/*"],
    )
    assert (findings["ListAudit"]["Action"], resources(findings["ListAudit"])) == ("s3:ListBucket", [bucket])
    assert findings["ListAudit"]["Condition"] == {"StringLike": {"s3:prefix": "audit/*"}}
    assert findings["ReadExceptions"]["Action"] == state["ReadExceptions"]["Action"] == "dynamodb:Query"


def test_the_data_policies_of_the_core_stack_admit_these_role_names() -> None:
    table = json.dumps(CORE["Resources"]["HistoryTable"]["Properties"]["ResourcePolicy"])
    bucket = json.dumps(CORE["Resources"]["ReportsBucketPolicy"]["Properties"])
    for role, policies in (("FindingsRole", [table]), ("ReportRole", [table, bucket])):
        name = properties(role)["RoleName"]["Fn::Sub"][0]
        assert all(f"role/{name}" in policy for policy in policies)
    environment = {name: properties(f"{name}Function")["Environment"]["Variables"] for name in ("Findings", "Report")}
    assert "PRIVATE_REPOSITORY_NAMES" not in environment["Report"]


def test_a_removed_user_is_out_within_the_hour() -> None:
    client = properties("UserPoolClient")
    assert client["EnableTokenRevocation"] is True
    assert client["RefreshTokenRotation"] == {"Feature": "DISABLED"}
    assert (client["RefreshTokenValidity"], client["TokenValidityUnits"]["RefreshToken"]) == (60, "minutes")
    assert (client["IdTokenValidity"], client["AccessTokenValidity"]) == (5, 5)
    assert client["ExplicitAuthFlows"] == ["ALLOW_REFRESH_TOKEN_AUTH"] and not client["GenerateSecret"]


def test_only_a_user_of_identity_center_signs_in_and_only_to_the_site() -> None:
    client = properties("UserPoolClient")
    hosts = ["https://${Distribution.DomainName}", "https://${SiteDomainName}"]
    for key, path in (("CallbackURLs", "/"), ("LogoutURLs", "/?signed-out")):
        condition, own, both = client[key]["Fn::If"]
        assert (condition, own) == ("IsOwn", [{"Fn::Sub": hosts[1] + path}])
        assert both == [{"Fn::Sub": host + path} for host in hosts]
    assert (client["AllowedOAuthFlows"], client["AllowedOAuthScopes"]) == (["code"], ["openid"])
    assert client["SupportedIdentityProviders"] == [{"Ref": "IdentityProvider"}]
    pool = properties("UserPool")
    assert pool["UsernameConfiguration"]["CaseSensitive"] is True
    assert pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
    allow = properties("SiteBucketPolicy")["PolicyDocument"]["Statement"][0]
    distribution = "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/${Distribution}"
    assert allow["Condition"] == {"StringEquals": {"AWS:SourceArn": {"Fn::Sub": distribution}}}


def test_findings_only_reads_the_security_hub_table() -> None:
    table = HISTORY.replace("-history-", "-sechub-")
    assert grants("FindingsRole")["ReadSechub"] == (["dynamodb:Query", "dynamodb:GetItem"], table, None)
    name = properties("FindingsFunction")["Environment"]["Variables"]["SECHUB_TABLE"]
    assert name["Fn::Sub"][0] == properties("SechubTable", CORE)["TableName"]["Fn::Sub"][0]
    role = properties("FindingsRole")["RoleName"]["Fn::Sub"][0]
    assert f"role/{role}" in json.dumps(properties("SechubTable", CORE)["ResourcePolicy"])
    workflow = (ROOT / ".github" / "workflows" / "apply.yml").read_text()
    for path in ("/api/accounts", "/api/failures", f"/api/failures/{'0' * 32}"):
        assert f'expect "$1" "$2" {path} 401' in workflow


def test_the_state_function_reads_only_the_states() -> None:
    statements = properties("StateRole")["Policies"][0]["PolicyDocument"]["Statement"]
    actions = {s["Sid"]: s["Action"] for s in statements if s["Sid"] != "OwnLogs"}
    assert actions == {
        "ReadStates": "dynamodb:Query",
        "ReadActiveFindings": "dynamodb:Query",
        "ReadExceptions": "dynamodb:Query",
        "GroupLookup": [f"identitystore:{a}" for a in ("GetUserId", "DescribeUser", "IsMemberInGroups")],
        "InstanceKey": "kms:Decrypt",
    }
    assert statements[0]["Condition"] == {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["STATE"]}}
    new = grants("StateRole")
    assert new["ReadActiveFindings"] == ("dynamodb:Query", f"{HISTORY}/index/gsi1", leading("ACTIVE"))
    assert new["ReadExceptions"] == ("dynamodb:Query", EXCEPTIONS, None)
    assert grants("FindingsRole")["ReadExceptions"] == new["ReadExceptions"]
    for role in of_type("AWS::IAM::Role"):
        assert "infraboundary" in json.dumps(role["PermissionsBoundary"]) and "ManagedPolicyArns" not in role


def test_the_site_is_cut_by_one_alarm_that_can_fire_again() -> None:
    alarm = properties("SiteAbuseAlarm", EDGE)
    assert alarm["TreatMissingData"] == "notBreaching"
    assert [m["MetricStat"]["Metric"]["MetricName"] for m in alarm["Metrics"][1:]] == ["BytesDownloaded", "Requests"]
    # The function compares the name of this alarm, and only this topic invokes it.
    name = "alrm-useast1-fndtrack-siteabuse-org"
    assert name in json.dumps(properties("CutoffFunction")["Environment"])
    assert "sns-useast1-fndtrack-siteabuse-org" in json.dumps(properties("CutoffPermission")["SourceArn"])
    assert "alrm-${R}-fndtrack-siteabuse-org" in json.dumps(alarm["AlarmName"])
    # Either threshold fires it, it publishes in the topic, and the topic calls the function.
    expression = "(bytes > ${SiteDownloadThresholdBytes}) OR (requests > ${SiteRequestThreshold})"
    assert alarm["Metrics"][0]["Expression"] == {"Fn::Sub": expression}
    assert (alarm["ComparisonOperator"], alarm["Threshold"]) == ("GreaterThanOrEqualToThreshold", 1)
    assert alarm["AlarmActions"] == [{"Ref": "SiteAbuseTopic"}]
    subscription = properties("CutoffSubscription", EDGE)
    assert (subscription["Protocol"], subscription["TopicArn"]) == ("lambda", {"Ref": "SiteAbuseTopic"})
    assert "function:fnc-useast2-fndtrack-cutoff-org" in json.dumps(subscription["Endpoint"])
    destinations = properties("CutoffFunction")["EventInvokeConfig"]["DestinationConfig"]
    assert list(destinations) == ["OnFailure"] and destinations["OnFailure"]["Type"] == "SNS"
    assert "fndtrack-alerts-org" in json.dumps(destinations["OnFailure"]["Destination"])
    cut = properties("CutoffRole")["Policies"][0]["PolicyDocument"]["Statement"][0]
    assert cut["Action"] == ["cloudfront:GetDistributionConfig", "cloudfront:UpdateDistribution"]
    distribution = "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/${Distribution}"
    assert cut["Resource"] == {"Fn::Sub": distribution}


def test_no_bucket_or_arn_leaves_the_stack() -> None:
    outputs = PORTAL["Outputs"]
    assert set(outputs) == {
        "UserPoolId",
        "ClientId",
        "LoginDomain",
        "DistributionId",
        "DistributionDomainName",
        "ApiRegionalDomainName",
    }
    assert not any(word in json.dumps(outputs) for word in ("Bucket", "Arn", "arn:", "AccountId"))
    assert list(EDGE["Outputs"]) == ["SiteCertificateArn"] and PORTAL["Parameters"]["SiteCertificateArn"]["NoEcho"]
    workflow = (ROOT / ".github" / "workflows" / "apply.yml").read_text()
    assert "'{login_domain: $domain, client_id: $client, data_mode: $mode}" in workflow
    private = {"SamlMetadataUrl", "IdentityStoreId", "SecOpsGroupId", "InstanceKeyArn", "PrivateRepositoryNames"}
    assert all(PORTAL["Parameters"][name]["NoEcho"] for name in private)


def test_each_stage_of_the_own_address_gives_its_row() -> None:
    def equals(stage: str) -> dict[str, Any]:
        return {"Fn::Equals": [{"Ref": "SiteStage"}, stage]}

    empty = {"Fn::Equals": [{"Ref": "SiteCertificateArn"}, ""]}
    assert PORTAL["Conditions"] == {
        "HooksRead": {"Fn::Not": [{"Fn::Equals": [{"Ref": "HooksExceptions"}, "off"]}]},
        "HooksWrite": {"Fn::Equals": [{"Ref": "HooksExceptions"}, "write"]},
        "IsPrepare": equals("prepare"),
        "IsOwn": equals("own"),
        "HasOwnCertificate": {"Fn::And": [{"Fn::Not": [{"Condition": "IsPrepare"}]}, {"Fn::Not": [empty]}]},
    }
    config = properties("Distribution")["DistributionConfig"]
    nothing = {"Ref": "AWS::NoValue"}
    assert config["Aliases"] == {"Fn::If": ["HasOwnCertificate", [{"Ref": "SiteDomainName"}], nothing]}
    own = {
        "AcmCertificateArn": {"Ref": "SiteCertificateArn"},
        "SslSupportMethod": "sni-only",
        "MinimumProtocolVersion": "TLSv1.2_2021",
    }
    default = {"CloudFrontDefaultCertificate": True}
    assert config["ViewerCertificate"] == {"Fn::If": ["HasOwnCertificate", own, default]}
    execute_api = {"Fn::Sub": "${Api}.execute-api.${AWS::Region}.${AWS::URLSuffix}"}
    assert config["Origins"][1]["DomainName"] == {"Fn::If": ["IsPrepare", execute_api, {"Ref": "ApiDomain"}]}
    # Written in every stage, and closed only in own.
    assert properties("Api")["DisableExecuteApiEndpoint"] == {"Fn::If": ["IsOwn", True, False]}
    rule = PORTAL["Rules"]["OwnAddressValues"]
    assert rule["RuleCondition"] == {"Fn::Not": [equals("prepare")]}
    assert [check["Assert"] for check in rule["Assertions"]] == [{"Fn::Not": [empty]}]


def test_only_the_exceptions_function_writes_and_only_the_api_invokes_it() -> None:
    granted = grants("ExceptionsRole")
    assert {sid: granted[sid] for sid in set(granted) - {"GroupLookup", "InstanceKey", "OwnLogs"}} == {
        "WriteExceptions": (["dynamodb:Query", "dynamodb:PutItem"], EXCEPTIONS, None),
        "ReadStates": ("dynamodb:Query", HISTORY, leading("STATE")),
        "ReadActiveFindings": ("dynamodb:Query", f"{HISTORY}/index/gsi1", leading("ACTIVE")),
        "CreateAudit": ("s3:PutObject", f"{BUCKET}/audit/*", None),
        "TellSecOps": ("sns:Publish", TOPIC, None),
    }
    # No other role of the portal writes an item or an object.
    writes = ("dynamodb:PutItem", "s3:PutObject")
    for name, resource in PORTAL["Resources"].items():
        if resource["Type"] == "AWS::IAM::Role" and name != "ExceptionsRole":
            assert not any(word in json.dumps(resource) for word in writes), name
    name = properties("ExceptionsRole")["RoleName"]["Fn::Sub"][0]
    for core in ("ExceptionsTable", "HistoryTable", "ReportsBucketPolicy"):
        assert f"role/{name}" in json.dumps(CORE["Resources"][core]["Properties"])

    assert "ExceptionsFunction" not in json.dumps(of_type("AWS::Lambda::Permission"))
    policy = properties("ExceptionsResourcePolicy")["PolicyDocument"]["Statement"]
    allow, deny = policy
    prefix = "arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:${Api}/*/POST"
    sources = [{"Fn::Sub": prefix + path} for path in WRITES.values()]
    assert (allow["Effect"], allow["Principal"]) == ("Allow", {"Service": "apigateway.amazonaws.com"})
    assert allow["Condition"]["ArnLike"] == {"aws:SourceArn": sources}
    assert (deny["Effect"], deny["Principal"]) == ("Deny", "*")
    assert deny["Action"] == ["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"]
    assert deny["Condition"] == {"ArnNotLike": {"aws:SourceArn": sources}}
    for route in of_type("AWS::ApiGatewayV2::Route"):
        method, path = route["RouteKey"].split()
        if method == "POST":
            assert route["Target"] == {"Fn::Sub": "integrations/${ExceptionsIntegration}"}, path


# In the CI a missing node fails the test: a skip would hide the control.
@pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="node runs the code of the edge function"
)
def test_the_guard_lets_through_get_and_small_posts_on_the_listed_paths() -> None:
    behavior = properties("Distribution")["DistributionConfig"]["CacheBehaviors"][0]
    assert sorted(behavior["AllowedMethods"]) == ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    assert behavior["FunctionAssociations"][0]["EventType"] == "viewer-request"

    def request(method: str, uri: str, length: str = "10", **headers: str) -> dict[str, Any]:
        sent = {"content-length": length} | headers if length else headers
        return {"method": method, "uri": uri, "headers": {key: {"value": value} for key, value in sent.items()}}

    identifier = "0" * 32
    cases = [
        (request("GET", "/api/anything", ""), None),
        (request("POST", "/api/exceptions", "8192"), None),
        (request("POST", "/api/exceptions", "8193"), 413),
        (request("POST", "/api/exceptions", "", **{"transfer-encoding": "chunked"}), 411),
        (request("POST", "/api/exceptions", "10", **{"transfer-encoding": "chunked"}), 411),
        (request("PUT", "/api/exceptions"), 405),
        (request("POST", "/api/findings"), 404),
        (request("POST", "/api/exceptions/x/change"), 404),
    ]
    paths = [path.replace("{id}", identifier) for path in WRITES]
    paths.append(f"/api/exceptions/h{identifier}/withdraw")
    cases += [(request("POST", path), None) for path in paths]
    script = properties("ApiGuardFunction")["FunctionCode"] + (
        f"\nconsole.log(JSON.stringify({json.dumps([case for case, _ in cases])}"
        ".map(function (request) { return handler({ request: request }).statusCode || null; })));"
    )
    node = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=30)  # noqa: S603, S607
    assert json.loads(node.stdout) == [expected for _, expected in cases]


def test_a_failed_change_or_a_lost_invocation_raises_the_alarm() -> None:
    pattern = properties("ExceptionsFailureFilter")["FilterPattern"]
    events = ("result_not_written", "email_not_sent", "not_confirmed", "unhandled_error")
    assert all(fnmatchcase(pattern, f'*$.event = "{event}"*') for event in events)
    assert '$.type = "platform.report"' in pattern and '$.record.status != "success"' in pattern
    alarm = properties("ExceptionsFailureAlarm")
    assert (alarm["Period"], alarm["Threshold"], alarm["TreatMissingData"]) == (300, 1, "notBreaching")
    assert alarm["MetricName"] == properties("ExceptionsFailureFilter")["MetricTransformations"][0]["MetricName"]
    assert "fndtrack-alerts-org" in json.dumps(alarm["AlarmActions"])


def test_each_mode_of_the_hooks_gives_only_its_permissions() -> None:
    parameter = PORTAL["Parameters"]["HooksExceptions"]
    assert (parameter["Default"], parameter["AllowedValues"]) == ("off", ["off", "read", "write"])
    assert PORTAL["Parameters"]["HooksTableKeyArn"]["NoEcho"]
    assert json.loads((ROOT / "parameters" / "org.json").read_text())["HooksExceptions"] == "write"
    given = {}
    for role in ("FindingsRole", "ExceptionsRole"):
        for statement in properties(role)["Policies"][0]["PolicyDocument"]["Statement"]:
            if "Fn::If" in statement:
                condition, allowed, otherwise = statement["Fn::If"]
                assert otherwise == {"Ref": "AWS::NoValue"}
                reach = (allowed["Action"], allowed["Resource"], allowed.get("Condition"))
                given[role, allowed["Sid"]] = (condition, *reach)
    name = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${Account}:table/tb-useast2-cfnhooks-exceptions-org"
    # The account is the one of the key; the padding keeps the index inside the list while it is empty.
    account = {"Fn::Select": [4, {"Fn::Split": [":", {"Fn::Sub": "${HooksTableKeyArn}::::"}]}]}
    table = {"Fn::Sub": [name, {"Account": account}]}
    key = {"Ref": "HooksTableKeyArn"}
    via = {"StringEquals": {"kms:ViaService": {"Fn::Sub": "dynamodb.${AWS::Region}.amazonaws.com"}}}
    manage = [f"dynamodb:{action}Item" for action in ("Get", "Put", "Delete")]
    assert given == {
        ("FindingsRole", "ScanHooks"): ("HooksRead", "dynamodb:Scan", table, None),
        ("FindingsRole", "HooksKey"): ("HooksRead", "kms:Decrypt", key, via),
        ("ExceptionsRole", "ManageHooks"): ("HooksWrite", manage, table, None),
        ("ExceptionsRole", "HooksKey"): ("HooksWrite", "kms:Decrypt", key, via),
    }
    # Nothing of the hooks outside a condition: with off the stack does not change.
    for function, condition in (("FindingsFunction", "HooksRead"), ("ExceptionsFunction", "HooksWrite")):
        variables = properties(function)["Environment"]["Variables"]
        for name in ("HOOKS_EXCEPTIONS", "HOOKS_TABLE"):
            assert variables[name]["Fn::If"][0] == condition
            assert variables[name]["Fn::If"][2] == {"Ref": "AWS::NoValue"}
