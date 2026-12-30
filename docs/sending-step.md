# The sending step

Contract for a repository that sends its findings. The action of this repository (`action.yml`) runs one tool on the
checkout of the caller and sends one report. Pin it by full commit SHA.

## What the repository needs

- Its entry in `config/repositories.json`, with these workflow files: `infra-scan.yml` for Checkov and
  `findings-report.yml` for pip-audit and gitleaks. A tool that the entry does not list is not expected, and the
  repository then leaves out its job and secret. The entry also names the one `branch` that sends, `main` or `develop`.
- The secret `FINDINGS_INGEST_URL`, the address of the reception, given as `env` of the step that calls the action.
  It is a secret and never a variable: public logs print variables.
- For Checkov, the secret `CHECKOV_RULES_READ_TOKEN`. Only the checkout of the rules gets it, not the action.
- Job permissions `contents: read` and `id-token: write`, no `environment:`, `continue-on-error: true` and
  `timeout-minutes`.
- A run of the registered branch started by `push`, `schedule` or `workflow_dispatch`. Anything else is rejected, also
  a run of `main` when the entry says `develop`.
- A GitHub-hosted Linux x64 runner.

The caller checks out; the action does not. gitleaks needs `fetch-depth: 0`: a shallow clone is a failed scan.

## Sending from `develop`

The examples below are for `main`. A repository registered in `develop` changes, in both workflows:

- the `branches` of `push` to `[develop]` in `findings-report.yml`, and `develop` among those of `infra-scan.yml`;
- `refs/heads/main` to `refs/heads/develop` in the `if` of both `report` jobs.

Only one branch sends, because a finding that a scan no longer sees is closed: two branches would open and close the
same finding in turns. The portal therefore says nothing about what is still in `main`.

GitHub runs `schedule` only on the default branch. Where the default branch is `main`, the weekly run does not serve a
repository registered in `develop`: its `report` jobs are skipped, and only `push` and `workflow_dispatch` on `develop`
send. `workflow_dispatch` also needs the workflow file, with that trigger, in the default branch; the `infra-scan.yml` of
the example does not have it.

Whoever can change the registered branch can change what is sent: protect `develop` as you protect `main`.

## `.github/workflows/findings-report.yml`

```yaml
name: findings-report

on:
  push:
    branches: [main]
  schedule:
    - cron: "17 7 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  report:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    timeout-minutes: 75
    continue-on-error: true
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        env:
          FINDINGS_INGEST_URL: ${{ secrets.FINDINGS_INGEST_URL }}
        with:
          tool: gitleaks
      - uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        if: ${{ !cancelled() }}
        env:
          FINDINGS_INGEST_URL: ${{ secrets.FINDINGS_INGEST_URL }}
        with:
          tool: pip-audit
```

## One more job in `.github/workflows/infra-scan.yml`

Add a weekly `schedule` to the workflow, give the existing jobs `if: github.event_name != 'schedule'` (keeping their
other conditions) and add this job. `RULES_REPOSITORY` and `RULES_COMMIT` are the ones the workflow already has, so
both jobs use the same rules. The token is never given to the jobs of pull requests together with `id-token: write`.

```yaml
  report:
    if: github.ref == 'refs/heads/main' && github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 40
    continue-on-error: true
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: app
          persist-credentials: false
      # If it fails, the action still runs and sends a failed scan.
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        continue-on-error: true
        with:
          repository: ${{ env.RULES_REPOSITORY }}
          ref: ${{ env.RULES_COMMIT }}
          token: ${{ secrets.CHECKOV_RULES_READ_TOKEN }}
          path: checkov-custom-rules
          persist-credentials: false
          sparse-checkout-cone-mode: false
          # `/docs/rules/` gives the severity of each rule; without it the scan fails.
          sparse-checkout: |
            /scripts/
            /rules/
            /rule_support/
            /docs/rules/
            /requirements.txt
      - name: Stop if the exceptions file of the rules reached the runner
        run: test -z "$(find . -path './checkov-custom-rules/*' -name exceptions.yaml)"
      - uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        env:
          FINDINGS_INGEST_URL: ${{ secrets.FINDINGS_INGEST_URL }}
        with:
          tool: checkov
          repository: app
          rules: checkov-custom-rules
          folders: templates
          environment: prod
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `tool` | required | `checkov`, `pip-audit` or `gitleaks` |
| `repository` | `.` | Folder of the checkout that is scanned |
| `rules` | empty | Checkov: checkout of the rules repository |
| `folders` | `templates` | Checkov: folders of templates, separated by spaces |
| `environment` | `prod` | Checkov: rule set |

## Behavior

- The action prints no finding and keeps no artifact, cache or summary. Besides its own warnings, `pip` or `curl` can
  print their errors.
- A scan or a sending that goes wrong does not fail the step. If Python cannot be set up, the step fails and nothing
  is sent; `continue-on-error` of the job keeps the workflow green.
- Inside the script of the action, only the program that sends the report gets the address and the token, not what
  installs the tools. The step that sets up Python can still request a token, as any step of the job.
- A tool that cannot be installed, has a wrong checksum or hash, fails or runs out of time gives a **failed scan**,
  which changes no finding. The packages are installed with hashes (`sender/locks/`), gitleaks by checksum
  (`sender/tools.json`), and Checkov must be the version that the `requirements.txt` of the rules fixes.
- Time: one scan and its sending have 20 minutes, set by the action, plus the installation of the tool.
  `timeout-minutes` of the job is the outer limit: a job that reaches it sends nothing.
- Size: each list of a report has a maximum (`maxItems` of `schemas/report.schema.json`, for example 10,000 findings).
  A report over it is a **failed scan** (`too_large`). So is a gitleaks report that the processing function cannot
  handle in its memory and time: one whose leaks have more than 250,000 commits together (for example one value added to
  more than 500 files, each in its own commit), or with about 700 values of one file that share commits and changed since the last
  scan. Such a report fails again on every scan: exclude leaks of that value or file in `.gitleaksignore`, with one line
  for each commit that adds the leak.

## Checkov

**The weekly run can switch off the other runs.** GitHub disables the scheduled workflows of a public repository after
60 days without activity. The state belongs to the workflow file, so the scan of pushes and pull requests in
`infra-scan.yml` can stop with it. Enable the workflow before the first change after a long pause, and make its scan a
required check where possible.

Exceptions of the central rules are not applied: an excepted result is sent as an open finding, for now.

## pip-audit

Only the files that git tracks named `requirements*.txt` or `*requirements*.lock` are audited; a `.txt` with a `.lock`
of the same name is skipped. Nothing is installed, so a file is audited only if it lists every package, direct and
indirect, pinned and with hashes.

A file without any `--hash` option (also an empty one) is not audited: the report lists it as not scanned, its earlier
findings stay as they were and the other files are audited. When that file is a `.lock`, the `.txt` of the same name is
listed as not scanned too. The step prints one warning with the number of files not audited; the portal does not show
them, only the report does. If there are requirement files and none can be audited, the scan fails. A file with hashes
fails the scan if it is broken, partly hashed or has a line `-r` or `--requirement`. A requirement that gives an address
without a package name also fails the scan: the whole line, which can hold a credential, is never sent.

Accepted exclusions are in `.github/pip-audit-ignore.txt`, one per line:

```text
<file> <identifier>  # comment
```

`<file>` is the path of the requirements file from the root, and the exclusion applies only to it. The comment holds
the reason and the review date. A badly written line fails the scan. The other checks of the repository should read
this same file, so that there are not two lists.

## gitleaks

A `.gitleaks.toml` of the repository is ignored: the default rules always apply. A finding is excluded only with its
line in `.gitleaksignore`. The scan has the limits of gitleaks and does not replace a review of the code.
