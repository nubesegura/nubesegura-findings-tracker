"""Components diagram of the findings tracker.

Needs drawio_lib.py, the diagram library of the organization, in PYTHONPATH.
Usage: python scripts/diagrams/architect_components.py docs [--png]
Writes architect_components.drawio and, with --png, the PNG (needs Chrome, Edge or Chromium and network access).
"""

import sys

from drawio_lib import Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 3440
d = Diagram("findings tracker components", W, 2600, cloud="aws")
d.title_bar("Findings tracker - AWS components (one environment)")

# Columns of the account, rows of the core stack, and the outside columns
X1, X2, X3, X4, X5, X6 = 660, 1040, 1420, 1860, 2260, 2500
R1, R2, R3, R4 = 340, 560, 730, 930
LEFT, RIGHT = 40, 3210
PORTAL_Y, POOL_Y, EDGE_Y, BAND_Y = 1420, 1720, 2110, 2370
FNS_X, FNS_Y, FNS_W, FNS_H = 940, 1290, 1400, 280


def outside(cid, x, y, w, h, label):
    d.box(cid, x, y, w, h, label, fill="#f1f5f9", stroke="#334155", valign="middle", align="center", bold=False)


def across(x):
    """Fraction of the width of the serving functions container at canvas x."""
    return (x - FNS_X) / FNS_W


def down(y):
    return (y - FNS_Y) / FNS_H


# Containers
d.container("acct", 420, 110, 2540, 2400, "AWS account: Security (no VPC)", "account")
d.container("core", 460, 170, 2460, 890, "Region us-east-2 - stk-useast2-fndtrack-core-org", "region")
d.container("portal", 460, 1100, 2460, 860, "Region us-east-2 - stk-useast2-fndtrack-portal-org", "region")
d.container("edge", 460, 1990, 2460, 250, "Region us-east-1 - stk-useast1-fndtrack-edge-org", "region", title="bottom")
d.container("band", 460, 2280, 2460, 200, "Deployment, monitoring and cost", "band")
d.container("src", 2640, 640, 260, 190, "Security Hub report<br>project", "external")
d.container("ecrext", LEFT, 740, 320, 180, "Container registry<br>(Shared Services)", "external")
d.container("hooks", 3040, 1190, 360, 210, "Account of the hooks project", "external")
d.container("mgmt", 3040, 1420, 360, 190, "Management account", "external")

# Outside
outside(
    "gha",
    LEFT,
    270,
    320,
    110,
    "Scan jobs of each repository<br>complete scan of the registered<br>branch, only allowed fields",
)
outside(
    "ecrjob",
    LEFT,
    520,
    320,
    140,
    (
        "ECR job of each repository<br>once a day and after publishing:<br>scans its images, reads all of<br>the "
        "results, only allowed fields"
    ),
)
outside("osv", 3040, 285, 340, 90, "OSV (api.osv.dev)<br>public vulnerability database")
outside("deploy", LEFT, 2310, 320, 120, "GitHub Actions<br>of this repository, only main")
outside("mail", 3040, 2320, 340, 100, "Operations mailbox")
d.icon("users", 200, 1280, "users", "user", "SecOps<br>(and anonymous Internet)", lab="above")
d.icon("registry", 200, 845, "ecr", "compute", "ECR scan and read role")

# Reception, pipelines and history
d.icon("apiIn", X1, R1, "api_gateway", "net", "apig-...-ingest-org<br>JWT authorizers: GitHub", lab="above")
d.icon("fnIn", X2, R1, "lambda", "compute", "fnc-...-ingest-org<br>claims, schema, secrets")
d.icon("reports", X3, R1, "s3", "storage", "bckt-...-reports-...<br>reports/ and audit/", lab="above")
d.icon("fnProc", X4, R1, "lambda", "compute", "fnc-...-process-org<br>history and severity", lab="above")
d.icon("fnPipe", X2, R2, "lambda", "compute", "fnc-...-pipeline-org", lab="above")
d.icon("dlq", X6, R2, "sqs", "integ", "sqs-...-process-dlq-org")
d.icon("logb", X1, R4, "s3", "storage", "bckt-...-accesslogs-...<br>S3 access log")
d.icon("exct", X2, R4, "dynamodb", "db", "tb-...-<br>exceptions-org", lab="right")
d.icon("table", X4, R4, "dynamodb", "db", "tb-...-<br>history-org", lab="left")

# Security Hub source
d.icon("sched", 1980, R3, "eventbridge-scheduler", "integ", "evs-...-sechub-org<br>4 readings a day")
d.icon("fnHub", X5, R3, "lambda", "compute", "fnc-...-sechub-org", lab="above")
d.icon("hubt", X5, R4, "dynamodb", "db", "tb-...-<br>sechub-org", lab="right")
d.icon("hubq", X6, R4, "sqs", "integ", "sqs-...-sechub-dlq-org")
d.icon("srcb", 2770, R3 - 15, "s3", "storage", "report bucket<br>and its KMS key")

# Portal
d.icon("cdn", 580, PORTAL_Y, "cloudfront", "net", "cfd-...-fndtrack-org<br>+ API guard function", lab="above")
d.icon("site", 580, 1660, "s3", "storage", "bckt-...-site-...<br>static site, private")
d.icon("apiOut", 800, PORTAL_Y, "api_gateway", "net", "apig-...-portal-org<br>JWT: Cognito", lab="above")
d.icon("pool", 1500, POOL_Y, "cognito", "sec", "cgnp-...-fndtrack-org<br>federation only", lab="above")
d.container("fns", FNS_X, FNS_Y, FNS_W, FNS_H, "Serving functions", "stack", title="bottom")
d.icon("fnState", 1140, PORTAL_Y, "lambda", "compute", "fnc-...-state-org")
d.icon("fnRep", 1420, PORTAL_Y, "lambda", "compute", "fnc-...-report-org")
d.icon("fnFind", 1780, PORTAL_Y, "lambda", "compute", "fnc-...-findings-org")
d.icon("fnExc", 2140, PORTAL_Y, "lambda", "compute", "fnc-...-exceptions-org<br>the only writer")
d.icon("cut", 2200, 1860, "lambda", "compute", "fnc-...-cutoff-org<br>disables the site", lab="left")
d.icon("acmApi", 2700, 1840, "certificate_manager_3", "sec", "acm-...-portal-org<br>API name, 2 alarms")
d.icon("hookt", RIGHT, 1330, "dynamodb", "db", "tb-...-cfnhooks-<br>exceptions-org", lab="above")
d.icon(
    "idc", RIGHT, 1520, "mxgraph.aws4.single_sign_on", "sec", "IAM Identity Center<br>and Identity Store", lab="right"
)

# us-east-1
d.icon("bytes", 760, EDGE_Y, "cloudwatch_2", "mgmt", "alrm-...-siteabuse-org<br>downloads and requests")
d.icon("acm", 1180, EDGE_Y, "certificate_manager_3", "sec", "acm-useast1-fndtrack-org<br>site certificate")
d.icon("certal", 1640, EDGE_Y, "cloudwatch_2", "mgmt", "alrm-...-site-cert-<br>30 and 7 days")
d.icon("snsEdge", 2200, EDGE_Y, "sns", "integ", "sns-...-siteabuse-org")

# Band
d.icon("cfn", 660, BAND_Y, "cloudformation", "mgmt", "CloudFormation (SAM)")
d.icon("bdg", 1100, BAND_Y, "budgets_2", "mgmt", "Budget, USD 5")
d.icon("cw", 1640, BAND_Y, "cloudwatch_2", "mgmt", "Logs 90 days,<br>alarms of both stacks")
d.icon("sns", 2200, BAND_Y, "sns", "integ", "sns-...-alerts-org")

# 1-11: reception, images, history and pipelines
d.edge("gha", "apiIn", (1, (R1 - 270) / 110), (0, 0.5), num="auto")
d.edge("ecrjob", "registry", (0.5, 1), (0.5, 0), num="auto", kind="trust", lp=-0.5)
d.edge("ecrjob", "apiIn", (1, 0.5), (0, 0.8), [(540, 590), (540, R1 + 23.4)], num="auto", lp=-0.4)
d.edge("apiIn", "fnIn", (1, 0.5), (0, 0.5), num="auto")
d.edge("fnIn", "reports", (1, 0.5), (0, 0.5), num="auto")
d.edge("reports", "fnProc", (1, 0.5), (0, 0.5), num="auto", kind="event")
d.edge("fnProc", "table", (0.5, 1), (0.5, 0), num="auto", lp=-0.3)
d.edge("fnProc", "osv", (1, 0.35), (0, (R1 - 11.7 - 285) / 90), num="auto", kind="external")
d.edge("fnProc", "dlq", (1, 0.75), (0.5, 0), [(X6, R1 + 19.5)], num="auto", kind="alert")
d.edge("apiIn", "fnPipe", (0.5, 1), (0, 0.5), [(X1, R2)], num="auto")
d.edge("fnPipe", "exct", (0.5, 1), (0.5, 0), num="auto")

# 12-15: Security Hub
d.edge("sched", "fnHub", (1, 0.5), (0, 0.5), num="auto", kind="event")
d.edge("fnHub", "srcb", (1, 0.3), (0, 0.5), num="auto")
d.edge("fnHub", "hubt", (0.5, 1), (0.5, 0), num="auto")
d.edge("fnHub", "hubq", (1, 0.75), (0.5, 0), [(X6, R3 + 19.5)], num="auto", kind="alert")

# 16-28: portal
d.edge("users", "cdn", (1, 0.5), (0, 0.5), [(380, 1280), (380, PORTAL_Y)], num="auto")
d.edge("cdn", "site", (0.5, 1), (0.5, 0), num="auto")
d.edge("users", "pool", (0.5, 1), (0.5, 1), [(200, 1800), (1500, 1800)], num="auto")
d.edge("pool", "idc", (1, 0.5), (0.5, 1), [(RIGHT, POOL_Y)], num="auto", kind="trust")
d.edge("cdn", "apiOut", (1, 0.5), (0, 0.5), num="auto")
d.edge("apiOut", "pool", (0.5, 1), (0, 0.5), [(800, POOL_Y)], num="auto", kind="trust", lp=0.4)
d.edge("apiOut", "fns", (1, 0.5), (0, down(PORTAL_Y)), num="auto")
d.edge("fns", "idc", (1, down(1520)), (0, 0.5), num="auto")
d.edge("fns", "hookt", (1, down(1330)), (0, 0.5), num="auto")
d.edge("fns", "reports", (across(X3), 0), (0.5, 1), num="auto", lp=-0.6)
d.edge("fns", "table", (across(X4), 0), (0.5, 1), num="auto")
d.edge("fns", "exct", (across(X2), 0), (0.5, 1), num="auto")
d.edge("fns", "hubt", (across(X5), 0), (0.5, 1), num="auto")

# 29-37: operation
d.edge("deploy", "cfn", (1, 0.5), (0, 0.5), num="auto", kind="control")
d.edge("cw", "sns", (1, 0.5), (0, 0.5), num="auto", kind="alert")
d.edge("sns", "mail", (1, 0.5), (0, 0.5), num="auto", kind="alert")
d.edge("cdn", "bytes", (0, 0.8), (0, 0.5), [(470, PORTAL_Y + 23.4), (470, EDGE_Y)], num="auto", kind="event")
d.edge(
    "bytes", "snsEdge", (0.5, 0), (0, 0.2), [(760, 2040), (2100, 2040), (2100, EDGE_Y - 23.4)], num="auto", kind="alert"
)
d.edge("certal", "snsEdge", (1, 0.7), (0, 0.7), num="auto", kind="alert")
d.edge("snsEdge", "mail", (1, 0.5), (0.5, 0), [(RIGHT, EDGE_Y)], num="auto", kind="alert")
d.edge("snsEdge", "cut", (0.5, 0), (0.5, 1), num="auto", kind="event", lp=0.3)
d.edge(
    "cut", "cdn", (0.5, 0), (1, 0.8), [(2200, 1620), (700, 1620), (700, PORTAL_Y + 23.4)], num="auto", kind="control"
)

bottom = d.legend(
    40,
    2540,
    W - 80,
    [
        (None, "Reception and history"),
        (1, "A scan job sends its report with its GitHub OIDC token. The API checks signature, issuer and audience."),
        (2, "The ECR job assumes its read role in Shared Services by OIDC, scans its images and reads the results."),
        (3, "It sends them to the same reception. This portal has no access to the registry."),
        (
            4,
            (
                "The function checks repository, registered branch, event and workflow file, the schema and that "
                "there are no secrets."
            ),
        ),
        (5, "The report is stored once. It is never replaced."),
        (6, "The stored object starts the processing (asynchronous, two retries)."),
        (7, "The changes of the findings are written in transactions."),
        (8, "Severity of a vulnerability, by its public identifier."),
        (9, "A report that could not be processed goes to the queue and raises an alarm."),
        ((10, 11), "A scan asks for the exceptions in force of its repository, with a token of another audience."),
        (None, "Security Hub source"),
        (12, "A schedule starts the reader four times a day (UTC)."),
        (
            13,
            (
                "The reader gets the report and the detail files of another project. The bucket and key are used, "
                "not created here."
            ),
        ),
        (14, "It keeps the history of those findings in its own table."),
        (15, "A reading or a schedule that fails goes to the queue and raises an alarm."),
        (None, "Website"),
        ((16, 17), "The browser loads the static site. Only the distribution reads its bucket."),
        ((18, 19), "The user signs in: Cognito sends the login to Identity Center with SAML."),
        ((20, 21, 22), "Calls to /api/* carry the token; the API, the second origin of CloudFront, checks it."),
        (23, "Every serving function reads the groups of the user, live, before it answers."),
        (
            24,
            (
                "Exceptions of the CloudFormation hooks, in their table of another account: findings lists, "
                "exceptions writes."
            ),
        ),
        (25, "Report reads the stored reports; findings reads the audit; exceptions creates audit records."),
        (26, "State, findings, report and exceptions read the history."),
        (27, "State and findings read the exceptions; only the exceptions function writes them."),
        (28, "Only findings reads the Security Hub history."),
        (None, "Operation"),
        (29, "GitHub Actions deploys with OIDC and without stored keys: a plan of main, applied by hand."),
        (
            (30, 31),
            "Alarms and budget send an email. The exceptions function also tells each change, and cutoff its result.",
        ),
        (
            (32, 33),
            "Alarm on the downloads and requests of the site. CloudFront publishes its metrics only in us-east-1.",
        ),
        (34, "The expiry alarms of the site certificate use the same topic."),
        (35, "The topic sends an email."),
        (
            (36, 37),
            "The alarm of the downloads calls a function that disables the distribution. It is enabled again by hand.",
        ),
    ],
    notes=[
        "Trust boundaries: GitHub to the reception API; GitHub to the registry; Internet to CloudFront, Cognito and "
        "the portal API; account to the other accounts; processing to OSV.",
        "The default AWS address of the portal API is closed. Bucket and table policies deny the data to everybody "
        "else.",
        "Not drawn: IAM roles, log groups, layers, resource policies, routes and permissions, DNS records (DNS "
        "repository) and the deploy role, boundary and artifacts bucket of the account baseline. The SAML "
        "application is created by hand.",
    ],
)
d.h = bottom + 40
d.write(args[0] if args else "docs", "architect_components", png="--png" in sys.argv)
