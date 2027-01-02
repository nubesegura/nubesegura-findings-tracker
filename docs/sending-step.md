# The sending step

Contract for a repository that sends its findings, or checks them against the accepted ones. The action of this
repository (`action.yml`) runs one tool on the checkout of the caller. Pin it by full commit SHA.
The tool `ecr` instead reports the [scan results of the container images](#container-images-ecr) of the repository.

| `mode` | What it does | Fails the job |
|---|---|---|
| `send` (default) | Scans and sends one report to the portal | No |
| `check` | Scans, compares with the exceptions of the portal and prints the result. Sends nothing | Yes |
| `ask` | Only reads the exceptions, for the job of Checkov that must not have the rules token | No |

## What the repository needs

- Its entry in `config/repositories.json`, with these workflow files: `infra-scan.yml` for Checkov and
  `findings-report.yml` for pip-audit and gitleaks, and for `ecr` the one that publishes the images. A tool that the
  entry does not list is not expected, and the repository then leaves out its job and secret. The entry also names the one `branch` that sends, `main` or `develop`.
- The secret `FINDINGS_INGEST_URL`, the address of the reception, given as `env` of the step that sends or asks.
  It is a secret and never a variable: public logs print variables.
- For Checkov, the secret `CHECKOV_RULES_READ_TOKEN`. Only the checkout of the rules gets it, not the action.
- To send: job permissions `contents: read` and `id-token: write`, no `environment:`, `continue-on-error: true` and
  `timeout-minutes`. The jobs that check are [below](#checking-a-scan).
- To send: a run of the registered branch started by `push`, `schedule` or `workflow_dispatch`. Anything else is
  rejected, also a run of `main` when the entry says `develop`. Asking for the exceptions is allowed from any branch,
  also in a pull request.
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
send. `workflow_dispatch` also needs the workflow file, with that trigger, in the default branch; the `infra-scan.yml`
of the example does not have it.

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
other conditions) and add this job. `RULES_REPOSITORY` and `RULES_REF` are the ones the workflow already has, so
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
          ref: ${{ env.RULES_REF }}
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

## Container images (`ecr`)

Once a day, and after each publication, the action asks Amazon ECR (`us-east-2`) to scan the current image, waits and
sends the result. The current image is the one tagged with the full SHA of the newest commit of the registered branch
that has one. The scan covers **only operating system packages**, not the libraries of the application. It only sends:
`check` and `ask` do not exist for `ecr`.

### What it needs besides the above

- `ecr` in the `workflows` of the entry, with the file that publishes the images.
- A read role of the repository, given by the registry. Its trust also names the workflow (`name:`).
- Two secrets: `ECR_READ_ROLE_ARN` (the role) and `FINDINGS_INGEST_URL`. Both go as `env`, never as variables.
- The registered branch as the default branch: GitHub runs `schedule` only there.
- Image names like `ecr-useast2-<context>-<image>-org`. They are visible in the workflow file and in its log: **never
  put the name of a client or of a confidential product in them.**
- Images tagged with the full commit SHA and built with `provenance` and `sbom` off. Otherwise a simple image becomes
  a list of images, which is not supported yet.

### `.github/workflows/publish-image.yml`

The publication and the daily run are in the same workflow file.

```yaml
name: publish-image

on:
  push:
    branches: [main]
  schedule:
    - cron: "37 6 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  publish:
    # Every job but `report` is left out of the daily run, so that it does not spend minutes.
    if: github.ref == 'refs/heads/main' && github.event_name != 'schedule'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      # Your own publication, with its own role: tag "$GITHUB_SHA", `--provenance=false --sbom=false`.
      - run: echo "publish the images"

  report:
    needs: publish
    # Also when the publication is skipped or fails, and only in the registered branch.
    if: ${{ !cancelled() && github.ref == 'refs/heads/main' }}
    runs-on: ubuntu-latest
    timeout-minutes: 35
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
          ECR_READ_ROLE_ARN: ${{ secrets.ECR_READ_ROLE_ARN }}
        with:
          tool: ecr
          images: ecr-useast2-demo-web-org ecr-useast2-demo-worker-org
```

### Rules

- **One call in each run, with all the images. Never inside a `matrix`.** Only the first report of a run is kept, and
  an image that it does not name closes its findings as "Image no longer published".
- The report is a job of its own, never a step of the job that publishes, and it has no `environment:`.
- Keep the `if:` of the registered branch, also with `!cancelled()`.
- No `pull_request_target`, `workflow_run` or `secrets: inherit`.
- Pin the action by full commit SHA.
- No other workflow file of the registered branch may have the same `name:` as this one: the role trusts the name.
- One image that ECR can never scan stops the updates of **all** the images of the repository.
- One report has at most 20 images and 10,000 findings. Over either, it is a failed scan (`too_large`).

### When it fails

The job stays green. The log says that the report was received, or that the scan failed and its reason; the portal
changes no finding. An image without a result is never sent as "no findings".

| Missing | Result |
|---|---|
| The role, or AWS denies it | Failed scan, `registry_unreadable` |
| The list of images | Failed scan, `tool_error` |
| The packages of the reader (installation) | Failed scan, `setup_failed` |
| `FINDINGS_INGEST_URL` or `id-token: write` | Nothing is sent: one warning. ECR is not asked to scan |

### Retiring images

To retire one of several images, take its name out of `images`: its findings close with the next good scan.

The **last** image needs these steps, in this order:

1. Add `ecr` to `allow_empty` in the entry of the repository, and wait until the portal has it.
2. Send once with `images: none`. Its findings close. Without step 1, it is a failed scan.
3. Remove the `report` job, `ecr` from the entry and the role in the registry.

If step 3 goes before step 2, the findings stay open. Only the exact text `none` retires: an empty or missing `images`,
or `none` next to a name, is always a failed scan.

## Checking a scan

`mode: check` stops the job unless every finding is covered by an exception or a mark of the portal that is in force.
Give these jobs **no** `continue-on-error`. It never reads `.github/pip-audit-ignore.txt` or `.gitleaksignore`.

### Software: `.github/workflows/software-check.yml`

```yaml
name: software-check

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 75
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
          mode: check
      - uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        if: ${{ !cancelled() }}
        env:
          FINDINGS_INGEST_URL: ${{ secrets.FINDINGS_INGEST_URL }}
        with:
          tool: pip-audit
          mode: check
```

### Checkov: two jobs in `.github/workflows/infra-scan.yml`

The token of the rules and `id-token: write` must never be in the same job, so one job asks and another scans.
`RULES_REPOSITORY` and `RULES_REF` are the ones the workflow already has.

```yaml
  accepted:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      id-token: write
    outputs:
      exceptions: ${{ steps.ask.outputs.exceptions }}
    steps:
      - id: ask
        uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        env:
          FINDINGS_INGEST_URL: ${{ secrets.FINDINGS_INGEST_URL }}
        with:
          tool: checkov
          mode: ask

  check:
    needs: accepted
    if: ${{ !cancelled() }}
    runs-on: ubuntu-latest
    timeout-minutes: 40
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: app
          persist-credentials: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          repository: ${{ env.RULES_REPOSITORY }}
          ref: ${{ env.RULES_REF }}
          token: ${{ secrets.CHECKOV_RULES_READ_TOKEN }}
          path: checkov-custom-rules
          persist-credentials: false
          sparse-checkout-cone-mode: false
          sparse-checkout: |
            /scripts/
            /rules/
            /rule_support/
            /docs/rules/
            /requirements.txt
      - name: Stop if the exceptions file of the rules reached the runner
        run: test -z "$(find . -path './checkov-custom-rules/*' -name exceptions.yaml)"
      - uses: nubesegura/nubesegura-findings-tracker@<full commit SHA>
        with:
          tool: checkov
          mode: check
          answer: ${{ needs.accepted.outputs.exceptions }}
          repository: app
          rules: checkov-custom-rules
          folders: templates
          environment: prod
```

The `check` job of Checkov must **never** have `id-token: write`: it has the token of the rules on disk, and the action
cannot prevent that permission.

The answer travels between the two jobs as one value of at most 100,000 bytes (several hundred exceptions and marks).
With a larger one, the `accepted` job reports an error with their number and hands over nothing: the check counts no
exception.

### Moving from the exclusion files

1. Before the change, register in the portal everything that the repository excludes today, or the check stops. A
   secret needs a "False positive" or "Revoked" mark. To see what is missing, run the check on a branch and use
   [Mark from a scan](#mark-from-a-scan).
2. In one change: add `exceptions: api` to the `send` steps, so that they send **every** finding, add the check, and
   list the tool in `exceptions_api` of the entry of `config/repositories.json`.

From then on no exclusion kept in the repository counts, in `send` with `exceptions: api` and in `check`.

### Result of a check

| Exit | Meaning | What to do |
|---|---|---|
| 0 | The scan is complete and nothing is open | Nothing |
| 1 | The scan is complete and some finding is open | Fix it, or register an exception or a mark in the portal. Then re-run **all** jobs: re-running only the failed one keeps the old answer of Checkov. A real secret is revoked first |
| 2 | The scan is not complete, or the check did not run. Never a pass | Read the error, which says why, and fix the cause: a tool that did not install or end, a shallow clone, missing rules, a requirements file without hashes, an empty scope, or an unknown `mode` or `exceptions` |

A repository without auditable requirements files ends in 2 with `tool: pip-audit`, also when its entry allows an
empty scope: leave that step out. So does a requirements file without any package that can be audited here.

A package that pip-audit skips (for example, one of another platform) does not stop the check: a warning names it.

**No answer is strict.** If the portal does not answer in about 90 seconds or refuses, the run has no token (a pull
request of a fork) or the answer is more than 2 hours old, the check goes on **without any exception** and says so:
every finding is open. The warning names the reason: `no_answer`, `refused`, `no_token` or `old_answer`. A pull
request of a fork also has no secrets, so the job of Checkov cannot get the rules. Pull requests of Dependabot read
only Dependabot secrets.

### What the log shows

One JSON line for each finding, with its result (`open`, `accepted`, `false_positive`, `revoked`), the last day of an
exception and the place: rule, file, resource, line, commit and count, or package, identifiers and versions. A last
line has the totals. The job of Checkov also shows the answer between its jobs: what is accepted and until when.
**In a public repository everybody can read this**, including where an open finding is.

The log never shows the value of a secret, the reason of an exception, who accepted it, a token or the address of the
portal.

### Mark from a scan

A finding seen only in a pull request is not in the portal. Copy its whole line from the log, open "Exceptions", choose
"Mark from a scan", paste it and write the reason. It can be marked as a false positive, or a secret as revoked. To
accept a Checkov or pip-audit finding for a time, use the form of a new exception. A secret cannot be accepted for a
time.

A mark of Checkov or gitleaks covers the results that were there: if the same place gets one more, all of them are open
again. A secret is named by its commit, so after a squash merge it is marked again.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `tool` | required | `checkov`, `pip-audit`, `gitleaks` or `ecr` |
| `repository` | `.` | Folder of the checkout that is scanned |
| `rules` | empty | Checkov: checkout of the rules repository |
| `folders` | `templates` | Checkov: folders of templates, separated by spaces |
| `environment` | `prod` | Checkov: rule set |
| `images` | empty | `ecr`: all the image names, separated by spaces, or exactly `none` |
| `mode` | `send` | `send`, `check` or `ask` |
| `exceptions` | `files` | `api`: `send` ignores the exclusion files and sends everything |
| `answer` | empty | Checkov with `check`: the output `exceptions` of the job that asked |

With `mode: ask` the output `exceptions` has the exceptions of one tool.

## Behavior

- `send` and `ask` print no finding; `check` does. No mode keeps an artifact, cache or summary. Besides its own
  messages, `pip` or `curl` can print their errors.
- With `send` or `ask`, a scan, a sending or a question that goes wrong does not fail the step. If Python cannot be set
  up, the step fails and nothing is sent; `continue-on-error` of the sending job keeps the workflow green.
- Inside the script of the action, only the program that sends or asks gets the address and the token, not what installs
  the tools, and a check of Checkov does not get them at all. The role of `ecr` goes the same way: only its program gets
  it. The step that sets up Python can still request a token, as any step of the job, and a program of the same job
  could look for these values, so this is only a partial defence.
- A tool that cannot be installed, has a wrong checksum or hash, fails or runs out of time gives a **failed scan**,
  which changes no finding. The packages are installed with hashes (`sender/locks/`), gitleaks by checksum
  (`sender/tools.json`), and Checkov must be the version that the `requirements.txt` of the rules fixes.
- Time: one scan and what follows it have 20 minutes, set by the action, plus the installation of the tool.
  `timeout-minutes` of the job is the outer limit: a job that reaches it sends nothing.
- Size: each list of a report has a maximum (`maxItems` of `schemas/report.schema.json`, for example 10,000 findings). A
  report over it is a **failed scan** (`too_large`). So is a gitleaks report that the processing function cannot handle
  in its memory and time: one whose leaks have more than 250,000 commits together (for example one value added to more
  than 500 files, each in its own commit), or with about 700 values of one file that share commits and changed since the
  last scan. Such a report fails again on every scan. With `exceptions: files`, exclude leaks of that value or file in
  `.gitleaksignore`, with one line for each commit that adds the leak; with `api` that file does not count.

## Checkov

**The weekly run can switch off the other runs.** GitHub disables the scheduled workflows of a public repository after
60 days without activity. The state belongs to the workflow file, so the scan of pushes and pull requests in
`infra-scan.yml` can stop with it. Enable the workflow before the first change after a long pause, and make its scan a
required check where possible.

Exceptions of the central rules are not applied: an excepted result is sent as an open finding, for now. A check
covers it only with an exception or a mark of the portal.

## pip-audit

Only the files that git tracks named `requirements*.txt` or `*requirements*.lock` are audited; a `.txt` with a `.lock`
of the same name is skipped. Nothing is installed, so a file is audited only if it lists every package, direct and
indirect, pinned and with hashes.

A file without any `--hash` option (also an empty one) is not audited: the report lists it as not scanned, its earlier
findings stay as they were and the other files are audited. When that file is a `.lock`, the `.txt` of the same name is
listed as not scanned too. The step prints one warning with the number of files not audited; the portal does not show
them, only the report does. In `check` it ends in 2. If there are requirement files and none can be audited, the scan
fails. A file with hashes fails the scan if it is broken, partly hashed or has a line `-r` or `--requirement`. A
requirement that gives an address without a package name also fails the scan: the whole line, which can hold a
credential, is never sent.

With `send` and `exceptions: files`, accepted exclusions are in `.github/pip-audit-ignore.txt`, one per line:

```text
<file> <identifier>  # comment
```

`<file>` is the path of the requirements file from the root, and the exclusion applies only to it. The comment holds
the reason and the review date. A badly written line fails the scan. The other checks of the repository should read
this same file, so that there are not two lists.

## gitleaks

A `.gitleaks.toml` of the repository is ignored: the default rules always apply. With `send` and `exceptions: files`,
exclude a finding with its line in `.gitleaksignore`. The scan has the limits of gitleaks and does not replace a review
of the code.
