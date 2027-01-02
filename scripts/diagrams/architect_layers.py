"""Layers diagram of the findings tracker.

Needs drawio_lib.py, the diagram library of the organization, in PYTHONPATH.
Usage: python scripts/diagrams/architect_layers.py docs [--png]
Writes architect_layers.drawio and, with --png, the PNG (needs Chrome, Edge or Chromium and network access).
"""

import sys

from drawio_lib import GREY, Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 3100
d = Diagram("findings tracker layers", W, 1900, cloud="aws")
d.title_bar("Findings tracker - layered view (one environment)")

LANES = [
    ("Clients", "user"),
    ("Edge, API and identity", "net"),
    ("Compute", "compute"),
    ("Data", "db"),
    ("Other projects<br>and services", "user"),
    ("Platform", "mgmt"),
]
TOP, LANE_H, GAP, BW, BH = 110, 180, 30, 400, 100
COL = {"A": 380, "B": 920, "C": 1460, "D": 2000, "E": 2540}


def lane_y(i):
    return TOP + i * (LANE_H + GAP)


def mid(i):
    return lane_y(i) + LANE_H / 2


def gap(i):
    """Corridor above lane i."""
    return lane_y(i) - GAP / 2


def px(col, fraction):
    return COL[col] + BW * fraction


stroke = [d.lane(f"lane{i}", lane_y(i), LANE_H, name, tint) for i, (name, tint) in enumerate(LANES)]


def node(cid, lane, col, title, role, **kw):
    d.node(
        cid,
        COL[col],
        lane_y(lane) + (LANE_H - BH) / 2,
        BW,
        BH,
        title,
        role,
        stroke=kw.pop("stroke", stroke[lane]),
        **kw,
    )


def other(cid, lane, col, title, role):
    node(cid, lane, col, title, role, stroke=GREY, dashed=True)


other("gha", 0, "A", "Scan jobs of each repository", "complete scan of the registered branch")
other("ecrjob", 0, "B", "ECR job of each repository", "scans its images and reads the results")
node("browser", 0, "C", "Browser of SecOps", "Flutter site; token only in memory")
node("mail", 0, "E", "Operations mailbox", "alarms, budget and changes")
node("apiIn", 1, "A", "Reception API", "GitHub token checks, request limits")
other("ecr", 1, "B", "Container registry (Shared Services)", "ECR scan results and read role")
node("cdn", 1, "C", "CloudFront and portal API", "site, token check, request limit, cut")
node("pool", 1, "D", "Cognito user pool", "federation only")
other("idc", 1, "E", "IAM Identity Center", "users, groups and Identity Store")
node("fnIn", 2, "A", "Reception and pipeline functions", "receive reports; give exceptions")
node("fnProc", 2, "B", "Processing function", "history and severity")
node("fnPor", 2, "C", "Portal functions", "state, findings, report, exceptions")
node("fnHub", 2, "D", "Security Hub reader", "scheduled, four times a day")
node("bucket", 3, "A", "Reports bucket", "reports/ and audit/, 1 year")
node("table", 3, "B", "History table", "findings, events and scans")
node("exct", 3, "C", "Exceptions table", "one writer, nothing deleted")
node("hubt", 3, "D", "Security Hub table", "its own findings and events")
other("osv", 4, "B", "OSV", "public vulnerability database")
other("hookt", 4, "C", "Table of the hook exceptions", "account of the hooks project")
other("src", 4, "D", "Security Hub report project", "report bucket and its KMS key")
node("cfn", 5, "A", "GitHub Actions and SAM", "OIDC, deploy role")
node("dlq", 5, "B", "Failure queues", "processing and Security Hub reader")
node("cw", 5, "C", "CloudWatch and budget", "logs 90 days, alarms")
node("sns", 5, "D", "Alert topics", "us-east-2 and us-east-1, email")

UP = -0.4
d.edge("gha", "apiIn", (0.3, 1), (0.3, 0), num="auto", lp=UP)
d.edge("ecrjob", "ecr", (0.5, 1), (0.5, 0), num="auto", kind="trust", lp=UP)
d.edge("ecrjob", "apiIn", (0.2, 1), (0.8, 0), [(px("B", 0.2), gap(1)), (px("A", 0.8), gap(1))], num="auto", lp=0.2)
d.edge("apiIn", "fnIn", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnIn", "bucket", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge(
    "bucket",
    "fnProc",
    (0.8, 0),
    (0.2, 1),
    [(px("A", 0.8), gap(3) - 6), (px("B", 0.2), gap(3) - 6)],
    num="auto",
    kind="event",
)
d.edge("fnProc", "table", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge(
    "fnProc",
    "osv",
    (0.9, 1),
    (1, 0.5),
    [(px("B", 0.9), gap(3) - 6), (1365, gap(3) - 6), (1365, mid(4))],
    num="auto",
    kind="external",
    lp=0.5,
)
d.edge("fnIn", "exct", (0, 0.5), (0.3, 1), [(340, mid(2)), (340, gap(4) + 8), (px("C", 0.3), gap(4) + 8)], num="auto")
d.edge("fnProc", "dlq", (0, 0.5), (0, 0.5), [(850, mid(2)), (850, mid(5))], num="auto", kind="alert", lp=0.6)
d.edge("fnHub", "hubt", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnHub", "src", (1, 0.5), (1, 0.5), [(2480, mid(2)), (2480, mid(4))], num="auto")
d.edge("browser", "cdn", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("browser", "pool", (0.8, 1), (0.5, 0), [(px("C", 0.8), gap(1)), (px("D", 0.5), gap(1))], num="auto")
d.edge("pool", "idc", (1, 0.5), (0, 0.5), num="auto", kind="trust")
d.edge("cdn", "pool", (1, 0.5), (0, 0.5), num="auto", kind="trust")
d.edge("cdn", "fnPor", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnPor", "idc", (0.85, 0), (0.5, 1), [(px("C", 0.85), gap(2)), (px("E", 0.5), gap(2))], num="auto", lp=0.3)
d.edge(
    "fnPor",
    "bucket",
    (0, 0.8),
    (0.5, 1),
    [(1420, mid(2) + 30), (1420, gap(4) - 8), (px("A", 0.5), gap(4) - 8)],
    num="auto",
    lp=0.3,
)
d.edge(
    "fnPor", "table", (0.2, 1), (0.8, 0), [(px("C", 0.2), gap(3) + 4), (px("B", 0.8), gap(3) + 4)], num="auto", lp=0.4
)
d.edge("fnPor", "exct", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnPor", "hubt", (0.8, 1), (0.2, 0), [(px("C", 0.8), gap(3) + 4), (px("D", 0.2), gap(3) + 4)], num="auto")
d.edge("fnPor", "hookt", (1, 0.8), (1, 0.5), [(1930, mid(2) + 30), (1930, mid(4))], num="auto", lp=0.3)
d.edge("cw", "sns", (1, 0.5), (0, 0.5), num="auto", kind="alert")
d.edge("sns", "mail", (1, 0.5), (1, 0.5), [(3010, mid(5)), (3010, mid(0))], num="auto", kind="alert")

bottom = d.legend(
    40,
    lane_y(len(LANES)) + 10,
    W - 80,
    [
        (1, "A scan job sends its report; the API checks the GitHub token."),
        (
            (2, 3),
            "The ECR job assumes its read role by OIDC, reads the scan results and sends them to the same reception.",
        ),
        ((4, 5, 6), "The function checks origin and content, stores the report, and that starts the processing."),
        (7, "Findings, events and scans, in transactions."),
        (8, "Severity of a vulnerability, by its public identifier."),
        (9, "A scan asks for the exceptions in force of its repository."),
        (10, "Report that could not be processed. Its alarm sends an email."),
        (11, "The reader keeps the history of the Security Hub findings."),
        (12, "It gets the report of another project; that bucket and its key are not created here."),
        (13, "The browser loads the site and asks for data on the same address."),
        ((14, 15), "Sign-in through Cognito with the user of Identity Center (SAML)."),
        ((16, 17), "The API checks the token and calls one function for each kind of data."),
        (18, "Each function reads the groups of the user, live, before it answers."),
        (19, "Report reads the stored reports; findings reads the audit; exceptions creates audit records."),
        ((20, 21), "The functions read history and exceptions; only the exceptions function writes exceptions."),
        (22, "Only findings reads the Security Hub history."),
        (23, "The exceptions of the CloudFormation hooks are listed and managed in their own table."),
        ((24, 25), "Alarms and budget send an email."),
    ],
    notes=[
        "The portal runs in the Security account. Grey dashed boxes belong to others; this portal has no access to the "
        "container registry.",
        "Roles, log groups and the cut of the site are detailed in the components diagram.",
    ],
    title="Flow legend and notes",
)
d.h = bottom + 40
d.write(args[0] if args else "docs", "architect_layers", png="--png" in sys.argv)
