# nubesegura-findings-tracker

Receives the reports of the security tools of each repository, including the scan results of its container images in
Amazon ECR, reads the Security Hub report of the accounts, keeps the history of what they find and shows it, behind
sign-in, to the security operations group.

**Status:** in construction, with real reports. The portal has the screens Repositories, Findings, with
the detail of each finding, Scans, with the download of the original report, and Accounts, with the failures of
Security Hub and the history of each one. `config/repositories.json` lists the first two pilots and three public test
repositories with findings on purpose, one of them for container images; the other pilots join later. The design is in
[docs/architecture.md](docs/architecture.md), its operation in [docs/runbook.md](docs/runbook.md) and what a
repository does to send in [docs/sending-step.md](docs/sending-step.md).

## Local demonstration

After `bash scripts/ci_local.sh setup`, one command shows the history of fake findings, without
an AWS account or network:

```bash
.venv/bin/python scripts/demo.py
```

## Configuration

The reception function reads `REPORTS_BUCKET` and `REGISTRY_FILE`. The processing function reads the same two
and `HISTORY_TABLE`. `.env.example` lists them.

## Local checks

On Linux, with Python 3.14 (and Flutter 3.50.1 once the site exists):

```bash
python3.14 -m venv .venv
bash scripts/ci_local.sh setup      # installs the locked tools into .venv
bash scripts/ci_local.sh            # every job
bash scripts/ci_local.sh lint       # one job: lint types imports test frontend iac workflows
```

A job whose subject does not exist yet prints `NOTHING CHECKED`; in GitHub it shows as skipped.

This repository is public and holds no real data.
