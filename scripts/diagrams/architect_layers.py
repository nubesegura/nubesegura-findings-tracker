"""Layers diagram of the findings tracker (draft).

Needs drawio_lib.py, the diagram library of the organization, in PYTHONPATH.
Usage: python scripts/diagrams/architect_layers.py docs [--png]
Writes architect_layers.drawio and, with --png, the PNG (needs Chrome, Edge or Chromium and network access).
"""

import sys

from drawio_lib import GREY, Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 2560
d = Diagram("findings tracker layers", W, 1600, cloud="aws")
d.title_bar("Findings tracker - layered view (one environment)", draft="spec 001")

LANES = [("Clients", "user"), ("Edge, API and identity", "net"), ("Compute", "compute"), ("Data and sources", "db"),
         ("Platform", "mgmt")]
TOP, LANE_H, GAP, BW, BH = 110, 180, 30, 400, 100
COL = {"A": 380, "B": 920, "C": 1460, "D": 2000}


def lane_y(i):
    return TOP + i * (LANE_H + GAP)


def mid(i):
    return lane_y(i) + LANE_H / 2


def gap(i):
    """Corridor above lane i."""
    return lane_y(i) - GAP / 2


stroke = [d.lane(f"lane{i}", lane_y(i), LANE_H, name, tint) for i, (name, tint) in enumerate(LANES)]


def node(cid, lane, col, title, role, **kw):
    d.node(cid, COL[col], lane_y(lane) + (LANE_H - BH) / 2, BW, BH, title, role,
           stroke=kw.pop("stroke", stroke[lane]), **kw)


node("gha", 0, "A", "Scan job of each repository", "complete scan of main, allowed fields", stroke=GREY, dashed=True)
node("browser", 0, "C", "Browser of SecOps", "Flutter site; token only in memory")
node("mail", 0, "D", "Operations mailbox", "alarms and budget")
node("apiIn", 1, "A", "Reception API", "GitHub token check, request limit")
node("cdn", 1, "B", "CloudFront and portal API", "site, token check, request limit")
node("pool", 1, "C", "Cognito user pool", "federation only")
node("idc", 1, "D", "IAM Identity Center", "users, groups and Identity Store", stroke=GREY, dashed=True)
node("fnIn", 2, "A", "Reception function", "origin, schema and secrets")
node("fnProc", 2, "B", "Processing function", "history, severity and text page")
node("fnPor", 2, "C", "Portal functions", "state (S2), findings and report (S3)")
node("bucket", 3, "A", "Reports bucket", "reports/ 1 year, summary/")
node("table", 3, "B", "History table", "findings, events and scans")
node("osv", 3, "D", "OSV", "public vulnerability database", stroke=GREY, dashed=True)
node("cfn", 4, "A", "GitHub Actions and SAM", "OIDC, deploy role")
node("dlq", 4, "B", "Failure queue", "reports not processed")
node("cw", 4, "C", "CloudWatch and budget", "logs 90 days, alarms")
node("sns", 4, "D", "Alerts topic", "email to operations")

UP = -0.4
d.edge("gha", "apiIn", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("apiIn", "fnIn", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnIn", "bucket", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("bucket", "fnProc", (0.8, 0), (0.2, 1), [(COL["A"] + BW * 0.8, gap(3) - 6), (COL["B"] + BW * 0.2, gap(3) - 6)],
       num="auto", kind="event")
d.edge("fnProc", "table", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("fnProc", "osv", (0.9, 1), (0.5, 0), [(COL["B"] + BW * 0.9, gap(3) - 6), (COL["D"] + BW / 2, gap(3) - 6)],
       num="auto", kind="external", lp=0.3)
d.edge("fnProc", "dlq", (0, 0.5), (0, 0.5), [(850, mid(2)), (850, mid(4))], num="auto", kind="alert", lp=0.5)
d.edge("browser", "cdn", (0.2, 1), (0.8, 0), [(COL["C"] + BW * 0.2, gap(1)), (COL["B"] + BW * 0.8, gap(1))], num="auto")
d.edge("browser", "pool", (0.5, 1), (0.5, 0), num="auto", lp=UP)
d.edge("pool", "idc", (1, 0.5), (0, 0.5), num="auto", kind="trust")
d.edge("cdn", "pool", (1, 0.5), (0, 0.5), num="auto", kind="trust")
d.edge("cdn", "fnPor", (0.8, 1), (0.2, 0), [(COL["B"] + BW * 0.8, gap(2)), (COL["C"] + BW * 0.2, gap(2))], num="auto")
d.edge("fnPor", "idc", (1, 0.5), (0.5, 1), [(COL["D"] + BW / 2, mid(2))], num="auto")
d.edge("fnPor", "table", (0.2, 1), (1, 0.3), [(COL["C"] + BW * 0.2, mid(3) - 20)], num="auto", lp=0.3)
d.edge("fnPor", "bucket", (0.5, 1), (0.5, 1), [(COL["C"] + BW / 2, gap(4)), (COL["A"] + BW / 2, gap(4))], num="auto",
       lp=-0.3)
d.edge("cw", "sns", (1, 0.5), (0, 0.5), num="auto", kind="alert")
d.edge("sns", "mail", (1, 0.5), (1, 0.5), [(2460, mid(4)), (2460, mid(0))], num="auto", kind="alert")

bottom = d.legend(40, lane_y(len(LANES)) + 10, W - 80, [
    ((1, 2), "The scan job sends its report; the API checks the token and the function checks origin and content."),
    ((3, 4), "The report is stored, and that starts the processing."),
    (5, "Findings, events and scans, in transactions."),
    (6, "Severity of a vulnerability, by its public identifier."),
    (7, "Report that could not be processed. Its alarm sends an email."),
    (8, "The browser loads the site and asks for data on the same address."),
    ((9, 10), "Sign-in through Cognito with the user of Identity Center (SAML)."),
    ((11, 12), "The API checks the token and calls one function for each kind of data."),
    (13, "Each function reads the group of the user, live, before it answers."),
    ((14, 15), "State and findings read the table. Only the report function reads the bucket."),
    ((16, 17), "Alarms and budget send an email."),
], notes=[
    "Stage 1 has no website: SecOps opens the text page of the bucket in the S3 console.",
    "Everything runs in the Security account. Grey dashed boxes belong to others.",
], title="Flow legend and notes")
d.h = bottom + 40
d.write(args[0] if args else "docs", "architect_layers", png="--png" in sys.argv)
