"""Components diagram of the findings tracker (draft).

Needs drawio_lib.py, the diagram library of the organization, in PYTHONPATH.
Usage: python scripts/diagrams/architect_components.py docs [--png]
Writes architect_components.drawio and, with --png, the PNG (needs Chrome, Edge or Chromium and network access).
"""

import sys

from drawio_lib import Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 2900
d = Diagram("findings tracker components", W, 2550, cloud="aws")
d.title_bar("Findings tracker - AWS components (one environment)", draft="spec 001")


def outside(cid, x, y, w, h, label):
    d.box(cid, x, y, w, h, label, fill="#f1f5f9", stroke="#334155", valign="middle", align="center", bold=False)


# Containers
d.container("acct", 400, 110, 1940, 1920, "AWS account: Security (no VPC)", "account")
d.container("core", 440, 170, 1860, 560, "Region us-east-2 - stk-useast2-fndtrack-core-org (stage 1)", "region")
d.container("portal", 440, 790, 1860, 720, "Region us-east-2 - stk-useast2-fndtrack-portal-org (stages 2 and 3)", "region")
d.container("edge", 440, 1560, 1860, 200, "Region us-east-1 - stk-useast1-fndtrack-edge-org (stage 2) and stk-useast1-fndtrack-cert-org (certificate)", "region",
            title="bottom")
d.container("band", 440, 1800, 1860, 200, "Deployment, monitoring and cost", "band")
d.container("mgmt", 2400, 1000, 460, 280, "Management account of the organization", "external")

# Outside
outside("gha", 40, 290, 280, 140, "GitHub Actions of each repository<br>complete scan of main,<br>only allowed fields")
outside("osv", 2440, 300, 320, 110, "OSV (api.osv.dev)<br>public vulnerability database")
outside("deploy", 40, 1840, 280, 120, "GitHub Actions<br>of this repository, only main")
outside("mail", 2440, 1850, 320, 100, "Operations mailbox")
d.icon("users", 180, 900, "users", "user", "SecOps<br>(and anonymous Internet)")

# Stage 1
d.icon("apiIn", 620, 360, "api_gateway", "net", "apig-...-ingest-org<br>JWT authorizer: GitHub")
d.icon("fnIn", 960, 360, "lambda", "compute", "fnc-...-ingest-org<br>claims, schema, secrets")
d.icon("reports", 1330, 360, "s3", "storage", "")
d.text("reportsLabel", 1362, 402, 190, 40, "bckt-...-reports-...<br>reports/ and summary/")
d.icon("fnProc", 1700, 360, "lambda", "compute", "")
d.text("fnProcLabel", 1690, 402, 190, 40, "fnc-...-process-org<br>history and severity")
d.icon("table", 2130, 600, "dynamodb", "db", "tb-...-<br>history-org", lab="right")
d.icon("dlq", 1700, 600, "sqs", "integ", "sqs-...-process-dlq-org")
d.icon("logb", 960, 600, "s3", "storage", "bckt-...-accesslogs-...<br>S3 access log")

# Stages 2 and 3
d.icon("cdn", 620, 1090, "cloudfront", "net", "cfd-...-fndtrack-org", lab="above")
d.icon("site", 620, 1350, "s3", "storage", "bckt-...-site-...<br>static site, private")
d.icon("pool", 1500, 1380, "cognito", "sec", "cgnp-...-fndtrack-org<br>federation only", lab="above")
d.icon("apiOut", 1000, 1090, "api_gateway", "net", "")
d.text("apiOutLabel", 1022, 1008, 200, 40, "apig-...-portal-org<br>JWT authorizer: Cognito")
d.container("fns", 1280, 890, 720, 340, "Serving functions", "stack")
d.icon("fnRep", 1400, 1060, "lambda", "compute", "fnc-...-report-org<br>stage 3")
d.icon("fnState", 1640, 1060, "lambda", "compute", "fnc-...-state-org<br>stage 2")
d.icon("fnFind", 1880, 1060, "lambda", "compute", "fnc-...-findings-org<br>stage 3")
d.icon("idc", 2630, 1130, "mxgraph.aws4.single_sign_on", "sec", "IAM Identity Center<br>and Identity Store", lab="above")

d.icon("cut", 2140, 1450, "lambda", "compute", "fnc-...-cutoff-org<br>disables the site", lab="left")

# us-east-1
d.icon("bytes", 760, 1650, "cloudwatch_2", "mgmt", "alrm-...-siteabuse-org<br>downloads and requests")
d.icon("acm", 1300, 1650, "certificate_manager_3", "sec", "acm-useast1-fndtrack-org<br>(with the own address)")
d.icon("snsEdge", 2000, 1650, "sns", "integ", "sns-...-siteabuse-org")

# Band
d.icon("cfn", 660, 1890, "cloudformation", "mgmt", "CloudFormation (SAM)")
d.icon("bdg", 1080, 1890, "budgets_2", "mgmt", "Budget, USD 5")
d.icon("cw", 1520, 1890, "cloudwatch_2", "mgmt", "Logs 90 days, alarms")
d.icon("sns", 2000, 1890, "sns", "integ", "sns-...-alerts-org")

# Stage 1 arrows
d.edge("gha", "apiIn", (1, 0.5), (0, 0.5), num="auto")
d.edge("apiIn", "fnIn", (1, 0.5), (0, 0.5), num="auto")
d.edge("fnIn", "reports", (1, 0.5), (0, 0.5), num="auto")
d.edge("reports", "fnProc", (1, 0.5), (0, 0.5), num="auto", kind="event")
d.edge("fnProc", "table", (1, 0.65), (0.5, 0), [(2130, 372)], num="auto", lp=-0.4)
d.edge("fnProc", "osv", (1, 0.35), (0, 0.44), num="auto", kind="external")
d.edge("fnProc", "reports", (0.5, 0), (0.5, 0), [(1700, 250), (1330, 250)], num="auto")
d.edge("fnProc", "dlq", (0.25, 1), (0.25, 0), num="auto", kind="alert", lp=0.55)
d.edge("users", "reports", (0.5, 0), (0.25, 1), [(180, 500), (1310.5, 500)], num="auto")

# Portal arrows
d.edge("users", "cdn", (1, 0.75), (0, 0.5), [(360, 919.5), (360, 1090)], num="auto")
d.edge("cdn", "site", (0.5, 1), (0.5, 0), num="auto", lp=0.3)
d.edge("users", "pool", (0, 0.5), (0.5, 1), [(90, 900), (90, 1480), (1500, 1480)], num="auto")
d.edge("pool", "idc", (1, 0.5), (0.5, 1), [(2630, 1380)], num="auto", kind="trust")
d.edge("cdn", "apiOut", (1, 0.5), (0, 0.5), num="auto")
d.edge("apiOut", "pool", (0.5, 1), (0, 0.5), [(1000, 1380)], num="auto", kind="trust", lp=0.4)
d.edge("apiOut", "fns", (1, 0.5), (0, round((1090 - 890) / 340, 4)), num="auto")
d.edge("fns", "idc", (1, round((1130 - 890) / 340, 4)), (0, 0.5), num="auto")
d.edge("fns", "table", (round((1940 - 1280) / 720, 4), 0), (0.5, 1), [(1940, 760), (2130, 760)], num="auto")
d.edge("fnRep", "reports", (0.5, 0), (0.75, 1), [(1400, 760), (1349.5, 760)], num="auto")

# Operation arrows
d.edge("deploy", "cfn", (1, 0.42), (0, 0.5), num="auto", kind="control")
d.edge("cw", "sns", (1, 0.5), (0, 0.5), num="auto", kind="alert")
d.edge("sns", "mail", (1, 0.5), (0, 0.4), num="auto", kind="alert")
d.edge("users", "apiOut", (1, 0.3), (0.5, 0), [(1000, 884.4)], num="auto")
d.edge("cdn", "bytes", (0, 0.8), (0, 0.5), [(500, 1113.4), (500, 1650)], num="auto", kind="event")
d.edge("bytes", "snsEdge", (0.5, 0), (0.5, 0), [(760, 1590), (2000, 1590)], num="auto", kind="alert")
d.edge("snsEdge", "mail", (1, 0.5), (0.5, 0), [(2600, 1650)], num="auto", kind="alert")
d.edge("snsEdge", "cut", (0.75, 0), (0.5, 1), [(2019.5, 1530), (2140, 1530)], num="auto", kind="event")
d.edge("cut", "cdn", (0.5, 0), (1, 0.8), [(2140, 1258), (700, 1258), (700, 1113.4)], num="auto", kind="control")

bottom = d.legend(40, 2070, W - 80, [
    (None, "Reception and history (stage 1)"),
    (1, "The scan job sends the report with its GitHub OIDC token. The API checks signature, issuer and audience."),
    (2, "The function checks repository, branch, event and workflow file, the schema and that there are no secrets."),
    (3, "The report is stored once. It is never replaced."),
    (4, "The new object starts the processing (asynchronous, two retries)."),
    (5, "The changes of the findings are written in transactions."),
    (6, "Severity of a vulnerability, by its public identifier."),
    (7, "Text page with the result."),
    (8, "A report that could not be processed goes to the queue and raises an alarm."),
    (9, "SecOps opens the text page in the S3 console, until stage 3."),
    (None, "Website (stages 2 and 3)"),
    ((10, 11), "The browser loads the static site. Only the distribution reads its bucket."),
    ((12, 13), "The user signs in: Cognito sends the login to Identity Center with SAML."),
    ((14, 15, 16), "Calls to /api/* carry the token; the API checks it and calls one function for each kind of data."),
    (17, "Every function reads the status and the group of the user, live, before it answers."),
    (18, "State reads only the state items; findings reads the table; report reads one scan."),
    (19, "Only the report function reads the stored reports."),
    (None, "Operation"),
    (20, "GitHub Actions deploys with OIDC and without stored keys."),
    ((21, 22), "Alarms on failures and on the number of requests send an email."),
    (23, "The portal API also answers on its own AWS address, with the same token, until the own address exists."),
    ((24, 25, 26), "Alarm on the downloads and requests of the site, with an email. CloudFront publishes its metrics only in us-east-1."),
    ((27, 28), "The same alarm calls a function that disables the distribution. It is enabled again by hand."),
], notes=[
    "Trust boundaries: GitHub to the reception API; Internet to CloudFront, Cognito and the portal API; account to the "
    "management account; processing to OSV; console users to the bucket and the table.",
    "Bucket and table policies deny the data to everybody else, administrators of the account included.",
    "The SAML application is created by hand in the console of Identity Center. DNS and certificates, only with the own address.",
])
d.h = bottom + 40
d.write(args[0] if args else "docs", "architect_components", png="--png" in sys.argv)
