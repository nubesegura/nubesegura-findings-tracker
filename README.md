# nubesegura-findings-tracker

Receives the reports of the security tools of each repository, keeps the history of their findings and shows it,
behind sign-in, to the security operations group.

**Status:** in construction, with real reports. The portal has the screens Repositories, Findings, with
the detail of each finding, and Scans, with the download of the original report. `config/repositories.json` lists the
first pilot and two public test repositories with findings on purpose; the other pilots join later.

## Local demonstration

After `bash scripts/ci_local.sh setup`, one command shows the history of fake findings and the page of stage 1, without
an AWS account or network:

```bash
.venv/bin/python scripts/demo.py
```

## Configuration

The reception function reads `REPORTS_BUCKET` and `REGISTRY_FILE`. The processing function reads the same two,
`HISTORY_TABLE` and, for its page, `PRIVATE_REPOSITORY_NAMES`. `.env.example` lists them.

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
