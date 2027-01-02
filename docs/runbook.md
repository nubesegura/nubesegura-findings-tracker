# Runbook - Findings Tracker (stages 1 to 3 and exceptions)

Security account. Operator actions use the `CloudOps` role.

| Stack | Region | Content |
|---|---|---|
| `stk-useast2-fndtrack-core-org` | us-east-2 | History, exceptions, reports, reception, the API of the pipelines, processing, the Security Hub reader and its table, alerts, budget |
| `stk-useast2-fndtrack-portal-org` | us-east-2 | Site, sign-in, portal API, `state`, `findings`, `report`, `exceptions` and `cutoff` functions |
| `stk-useast1-fndtrack-edge-org` | us-east-1 | Alarm of the site and its topic, which calls `cutoff`; certificate of the site |

The repository is public: never paste account IDs, ARNs, bucket names, email addresses, role names or private
repository names into an issue, a pull request or a log.

## GitHub settings, before the first workflow reaches `main`

1. Environment `infra`, created by hand:
   - Deployment branches and tags: "Selected branches and tags", one rule, branch `main`.
   - Required reviewers: none.
   - "Allow administrators to bypass configured protection rules": off.
2. Secrets of the environment `infra` (not of the repository), each in one line:

   | Secret | Value |
   |---|---|
   | `ROLE_ARN` | ARN of the deploy role of the accounts baseline in Security |
   | `ROLE_ID` | Unique ID (`AROA...`) of that role, masked like the other private values. Loaded as shown below |
   | `ALERT_EMAIL` | Mailbox of the alarms and budget notices |
   | `BREAK_GLASS_ROLE_NAME` | Name of the break-glass role of the baseline |
   | `PRIVATE_REPOSITORY_NAMES` | JSON object, numeric repository ID to name: `{"<id>":"<name>"}`, or `{}` |

   `ROLE_ID` is loaded without showing it, and again, before any run, if the role is created again:

   ```bash
   id="$(aws iam get-role --profile <profile> --role-name <role name> --query Role.RoleId --output text)" &&
     printf %s "$id" | gh secret set ROLE_ID --env infra --repo <owner>/<repository>
   ```

   The portal needs four more, set together once the SAML application exists (below). While none is set, the portal
   and edge stacks are left out; with only some of them set, `deploy` stops.

   | Secret | Value |
   |---|---|
   | `SAML_METADATA_URL` | Metadata address of the SAML application of this portal |
   | `IDENTITY_STORE_ID` | IAM Identity Center, settings, identity source |
   | `SECOPS_GROUP_ID` | ID of the group `SecOps` in the identity store |
   | `INSTANCE_KEY_ARN` | ARN of the KMS key of the Identity Center instance |

3. Secret of the repository: `CHECKOV_RULES_READ_TOKEN` (fine-grained, `contents: read` of the rules repository only,
   with an end date). Add it also as a Dependabot secret, so that `custom-rules-scan` runs on the pull requests of
   Dependabot.
4. Ruleset of `main`: pull request required, no force push, no deletion, required checks `python`, `iac`, `workflows`,
   `custom-rules-scan`, `Template drift`, `pip-audit`, `gitleaks` and `Dependabot coverage`. The deployment does not
   wait for the checks: this rule is what stops a merge with a failed one.
5. Repository public, secret scanning with push protection, approval required for the workflows of every outside
   contributor, and default permissions of `GITHUB_TOKEN` read only (Settings, Actions, General).
6. After the first deployment: in each repository that sends reports, the secret `FINDINGS_INGEST_URL`, with the
   output `ReceptionUrl` of the stack. It is a secret and not a variable because the logs of a public repository are
   public and show variables. Load it through stdin, so that it is never printed, with the profile of the account of
   the stack:

   ```bash
   aws cloudformation describe-stacks --profile <profile> --region us-east-2 --stack-name <stack> \
     --query "Stacks[0].Outputs[?OutputKey=='ReceptionUrl'].OutputValue" --output text |
     gh secret set FINDINGS_INGEST_URL --repo <owner>/<repository>
   ```

   `<stack>` is `stack_name` of the core stack in `samconfig.toml`. No workflow of this repository uses the secret.

### What protects the deployment

**The protection is the environment `infra`, with its branch rule (only `main`) and no administrator bypass.** GitHub
checks the branch rule before a job gets its secrets or a token. Both workflows also refuse any other branch, and
`changesets.sh guard` stops the deployment if the branch rule is missing or allows another branch, or if administrators
can bypass. A pull request of a fork gets no token and no secret.

`infra` has no required reviewer, so no run waits for an approval. `deploy` only creates the change set; `apply` is
started by hand with the plan, after the owner agrees. **GitHub does not enforce that agreement: anyone with write access
to the repository can start `apply`, limited to `main`.**

## Deployment

1. Merge into `main`. `deploy` builds the functions and the site and creates the change sets. It executes none.
   A change of documentation only starts no run: use "Run workflow" on `main`.
2. Read the table of each stack in the summary of the run. Values are not shown: see them in the CloudFormation console, tab Change
   sets.
3. After the owner agrees: Actions, `apply`, "Run workflow" on `main` with the plan shown (`plan-<SHA>-<run>-<attempt>`).
   It executes core, portal and edge in that order, then publishes the site and tests it. A run without changes in the
   stacks is applied the same way: it publishes the site, within the 7 days that its artifact lasts.
4. Download the logs of both runs, copy their summaries too, and search them for private values:

   ```bash
   grep -rniE '[0-9]{12}|AROA[A-Z0-9]{12}|arn:aws|bckt-|AWSReservedSSO|d-[0-9a-f]{10}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z]|https?://[^ ]*(saml|metadata)' <folder>
   grep -rniF -f <file outside the repository> <folder>
   ```

   The file of the second search has one value per line: account ID, email, suffix of the SecOps role, name of the
   break-glass role and each private repository name. Delete it afterwards. A commit SHA or an ID of the runner can
   match the first search: read each line. If a private value shows, delete the run and fix the cause.

**Never** use "Re-run with debug logging", nor set `ACTIONS_STEP_DEBUG` or `ACTIONS_RUNNER_DEBUG`: the debug log of a
public repository shows internal values that the masks may not cover.

The code of the functions passes from `build` to `plan` in an artifact that lasts **1 day**. If `plan` runs again
later, the download fails: use "Run workflow" on `main` for a new run (not "Re-run failed jobs", which does not build
again).

`plan` uploads the packages with `--force-upload`. `apply` uses the packages of the plan.

`data_mode` of the site comes from `DataMode` in `parameters/org.json`, and `apply` publishes it: `real` for real
reports; `sample` shows the notice of fake data.

`apply` refuses a plan when `main` has moved, when there is a newer `deploy` run, when that run did not succeed or when
the change set is gone. Run `deploy` again. The two workflows share one queue with room for one waiting run.

### First deployment, in order

1. The list of repositories of the rules repository (`repos.yaml`) has this repository, merged there.
2. Repository settings (5 above), then the environment `infra` with its secrets (1 and 2) and the rules token (3).
3. First commit **without** `.github/workflows`, pushed to `main`.
4. Ruleset of `main` (4). If GitHub does not offer a check that has never run, add it after step 6 and before the merge.
5. Check that the accounts baseline exists in Security (deploy role, boundary, artifacts bucket, API Gateway logs role).
6. Pull request with everything else, workflows included. Wait for its checks.
7. Merge. Read the change set of `deploy` and, after the owner agrees, run `apply`.
8. Confirm the subscription email. While it is pending, alarms and budget notices are lost.
9. GitHub setting 6, then the acceptance checks, **C9 first**.

### First deployment of the portal

Before it: the sign-in of the controls portal is proven; the permissions boundary of the accounts baseline admits
`iamr-*-fndtrack-*` for the three calls to the Identity Store (IB9), or `GET /api/state` answers 503 to everybody; and a
read shows that `DescribeUser` returns `UserStatus` for a user, or everybody gets 503 too:

```bash
aws identitystore describe-user --profile <profile> --identity-store-id <id> --user-id <user id> --query UserStatus
```

In this order. Steps 2, 4 and 8 are the owner's, by hand:

1. The core stack is deployed and up to date.
2. IAM Identity Center console of the Shared Services account (delegated administrator, us-east-2): create a customer
   managed SAML 2.0 application "Findings tracker". Do not assign any group there: see step 3.
   - ACS URL: `https://<LoginDomainPrefix of parameters/org.json>.auth.us-east-2.amazoncognito.com/saml2/idpresponse`.
   - Audience: a provisional value; step 8 replaces it.
   - Subject: `${user:subject}`, format `unspecified`, no other attribute. It sends the user name, which the portal
     looks up exactly.
3. The identity repository of the organization assigns the group `SecOps` to the application, as code. If it is not ready,
   assign it in the console and remove that assignment before the code creates it. The test user that must receive 403 is
   assigned by hand and removed after the checks.
4. Set the four secrets of the portal in the environment `infra`.
5. Run `deploy` on `main`, read the change set of the portal and run `apply`. It creates the portal stack and publishes
   the site. Go on with step 6 right away.
6. Run `deploy` again. It now plans the edge stack. Run `apply`.
7. Confirm the email of `sns-useast1-fndtrack-siteabuse-org` (us-east-1). Both subscriptions of that topic, the email
   and the function, must show **Confirmed**.
8. In the application: audience `urn:amazon:cognito:sp:<UserPoolId>` and start URL `https://<DistributionDomainName>/`
   (the own name after step 4 of "Own address"), both from the outputs of the portal stack (CloudFormation console).
   The sign-in does not work before this.
9. Sign in and out with a `SecOps` user; another user is refused.

### Blocked changes

The run stops, and nothing is executed, on:

- any replacement, and a possible replacement caused by a change of the template itself;
- a deletion, or a possible replacement, of the table, a bucket, a bucket policy, the user pool or its client, the
  distribution, an API or its domain name. Reverting the templates of the own address removes a domain name: go back by
  stage instead;
- a deletion of an audit log group (reception, its access log, portal access log, `state`, `findings`, `report`,
  `exceptions`, `pipeline`, Security Hub reader);
- a change set with no changes listed, or one that cannot be read.

A possible replacement that only comes from a value of another resource (usual for the permissions of a function when
its code changes) is shown and does not stop. A change of the deletion protection, lifecycle, policy or retention of
the table, the buckets or the user pool is marked **CHECK** and does not stop either, because legitimate deployments need it (for example,
the removal of an object): read it in the console before `apply`. There is no switch to skip a block: correct
the template, or change the check in a reviewed pull request and remove it again afterwards.

### When a deployment fails

The log shows the stack state, the logical IDs and the kind of error. Read the reason in the CloudFormation console.

| State or symptom | What to do |
|---|---|
| `UPDATE_ROLLBACK_COMPLETE` | Fix, merge or run `deploy` again, then `apply` |
| `UPDATE_ROLLBACK_FAILED` | Console, "Continue update rollback", then as above |
| `REVIEW_IN_PROGRESS` | A first change set not executed. Apply it, or run `deploy` again |
| `ROLLBACK_COMPLETE` (first creation failed) | Delete the stack, check the leftovers below, run `deploy` again |
| `ROLLBACK_FAILED` on the first creation | See 'First creation that does not clean up' below |
| First creation of the portal ends in `ROLLBACK_FAILED` on the user pool | Check that the pool has no users, turn its deletion protection off, delete the stack and the pool, run `deploy` again |
| "SiteStage cannot skip a step" | Set the next stage in `parameters/org.json`, not a later one |
| "The stage of the portal stack cannot be read" or "The certificate of the site cannot be read" | Read the stack in the console, then run `deploy` again |
| "The edge stack gives no certificate of the site" | `SiteStage` is past `prepare` without the certificate: apply `prepare` first |
| A certificate stays pending validation | `apply` stops after 45 minutes and the stack stays `UPDATE_IN_PROGRESS` until ACM gives up (72 hours); nothing else can be deployed meanwhile. Publish its validation record (ACM console, Region of the stack), wait for the final state, then `deploy` and `apply`. To leave earlier, with the owner's approval: "Cancel update" on a stack being updated, or delete a stack being created |
| "The site is disabled: the portal stack is not executed" | See 'The site was cut'. Core was executed; after enabling the site, run `deploy` and `apply` again |

#### First creation that does not clean up

The rollback cannot delete the new table, because its deletion protection refuses it. The owner does these steps by
hand; nothing here is automatic.

1. Check that the table `tb-useast2-fndtrack-history-org` has no items.
2. Delete the stack. The console may ask to retain what it cannot delete: retain the table.
3. Turn the deletion protection of the table off and delete the table.
4. Look for anything else left with a fixed name (buckets, log groups). Delete only what is empty and from this failed
   creation.
5. Fix the cause and run `deploy` again.

**What `Retain` leaves.** The tables, both buckets, their two policies and the audit log groups use
`RetainExceptOnCreate`: a failed first creation removes them (except the protected table, above), and they are kept
when a working stack is deleted. Their names are fixed, so one that is left behind makes the next creation fail with
"already exists". If it holds data, never delete it: import it.

#### Import after the stack was deleted

1. Make a copy of `templates/core.yaml`, outside the repository, with only the parameters and these resources:
   `HistoryTable`, `ExceptionsTable`, `SechubTable`, `AccessLogBucket`, `AccessLogBucketPolicy`, `ReportsBucket`,
   `ReportsBucketPolicy`, `IngestLogGroup`, `IngestAccessLogGroup`, `PipelineLogGroup` and `SechubLogGroup`, without
   `Transform`. From `ReportsBucket`, `ExceptionsTable` and `SechubTable` remove `DependsOn`, from `ReportsBucket` also
   `NotificationConfiguration`, and remove the outputs.
2. Create a change set of type `IMPORT` for `stk-useast2-fndtrack-core-org` with the identifiers: the three table
   names, the two bucket names (also for their policies) and the four log group names. Read it and execute it.
3. Run `deploy` and `apply`: they add the rest and connect the bucket to the processing function.

**Before the edge stack is deleted**, take the site back to the stage `prepare` ("Own address"): CloudFront holds its
certificate until then. A rebuild also starts in `prepare`.

**Portal stack deleted.** The user pool and the log groups `lg-useast2-fndtrack-portal-access-org` and
`/aws/lambda/fnc-useast2-fndtrack-{state,findings,report,exceptions}-org` stay. Delete the edge stack first. Then either import
those resources (as above, with `templates/portal.yaml`), or delete them (the login domain before the pool) before the next creation.
A new pool or distribution means step 8 again.

**Going back:** revert with a pull request, then `deploy` and `apply`. An older plan cannot be applied.
The revert keeps the log groups that the change created: `scripts/changesets.sh` stops a plan that removes them.
**Once a report of ECR images was received, also a failed one**, never go back to a version before the one that added
ECR images (commit `9dbe5f1`): the code before it does not know this tool and leaves the portal without screens. To stop new reports, take
`ecr` out of the entry in `config/repositories.json`.

## Security Hub source

The reader `fnc-useast2-fndtrack-sechub-org` reads the report of the Security Hub report project at 11:50, 12:50, 17:50
and 23:50 UTC. What it does is in [architecture](architecture.md#security-hub).

### Turn it on and off

Set `SecurityHubSource` in `parameters/org.json` to `on` or `off` in a pull request, merge, `deploy`, read the change set
and `apply`.

- **Before `on`:** the report project must admit `iamr-useast2-fndtrack-sechub-org` in the policies of its bucket and of
  its key.
- **Have `apply` end at least 10 minutes before a reading.**
- **`off`** removes the access of the reader to the bucket and the key, the schedule, its group and role, and the alarm.
  The table and the function stay, and the portal shows the last data, marked as old after 26 hours.

### The alarm `sechub`

`alrm-useast2-fndtrack-sechub-org` is in ALARM while the failure queue of the reader holds a message: a reading failed,
or the schedule could not start the reader. A message lasts 10 hours, so a fault that goes on sends an email every day.
Nothing has to be reprocessed and the queue does not have to be emptied: the next reading repeats what is left.

Read the log of the reader:

```bash
aws logs filter-log-events --profile <profile> --region us-east-2 \
  --log-group-name /aws/lambda/fnc-useast2-fndtrack-sechub-org --start-time <milliseconds since 1970>
```

| In the log (`result`, `reason`) | It means | Do |
|---|---|---|
| `failed`, `unreadable` | The list or a report is missing or denied | Check with the report project that the file exists and that its bucket, key and alias still admit the reader |
| `failed`, `not_valid`, `unknown_version`, `no_findings` or `too_large` | The list or the report is not what the reader admits | Ask the report project to correct it. A change of its fields or version needs a change here first |
| `not_processed` (with the type of the error) | A temporary or unexpected fault | Wait for the next reading; if it repeats, fix what the type of the error names |
| `configuration_error` | A variable of the function is missing | Correct the template and deploy |
| No line of that time | The reader was not started, or was stopped before it could log | Look at the schedule `evs-useast2-fndtrack-sechub-org` and the metrics of the function |

Other results (`processed`, `up_to_date`, `deferred`, `superseded`, `off`) are not failures. `deferred` means that the
time ran short: the next reading goes on.

A failed reading changes no finding, and the portal shows "Scan failed". A failed list stops every report until it can
be read.

### Restore or rebuild its table

**Restore.** Point-in-time recovery keeps 35 days. Follow "Restore of the table of exceptions", with these changes:

- Use `tb-useast2-fndtrack-sechub-org`, restored to `tb-useast2-fndtrack-sechub-restore-org`.
- Instead of cutting the portal API, turn the source off (above), and turn it on again at the end.
- The statement `DenyWriteItems` to change, for a time, is that of `SechubTable` (only the reader puts items).

**Rebuild.** With an empty table, the next reading processes every report that the list still has (the report project
keeps them 365 days); the identifiers of findings and accounts change, and so do the addresses of their pages. Do not
replace a table that holds items without a reviewed plan.

### Going back to an earlier version

Keep the table (see "Table of Security Hub left behind after a failed deployment"). The report admits an optional
`project_name` only from commit `70704ce`: once the report project sends it, every reading of an earlier version fails.

## Own address

| Name | For |
|---|---|
| `finding-tracker.nube-segura.com` (`<site>`) | Site |
| `api.finding-tracker.nube-segura.com` | Portal API, origin of `/api/*` |

The names are public, also in certificate logs. The stage of the move is `SiteStage` in `parameters/org.json`.

| Stage | Distribution | Origin of `/api/*` | `execute-api` | Sign-in works on |
|---|---|---|---|---|
| `prepare` | AWS name and certificate | `execute-api` | Open | AWS name |
| `both` | Also `<site>`, own certificate, TLS 1.2 | Own API name | Open | AWS name and `<site>` |
| `own` | Same | Same | **Closed** | `<site>` only |

**Never skip `both`, in either direction:** `deploy` compares with the deployed stage and stops.

The certificate of the site is made by the edge stack (us-east-1). After `prepare`, `deploy` reads its ARN from the output
of that stack, masks it and passes it to the portal stack; a failed read stops the plan.

In order. Each step leaves a working system if the work stops there.

1. **Temporary certificate** (owner): one public certificate with the two names in us-east-2 of the same account, DNS
   validation. Publish its two validation records in the DNS repository and wait until it is **Issued**. ACM gives the
   same record for the same name in the same account, in every Region, so the certificates of the stacks are validated by
   them. Without the records, `apply` waits for the certificates and runs out of time. Never remove the records while a
   certificate exists: the renewal needs them.
2. `deploy` and `apply` in `prepare`. It creates both certificates, the API name and four expiry alarms. The AWS
   addresses work as before.
3. DNS aliases, from the outputs of the portal stack (CloudFormation console): `<site>` A and AAAA to CloudFront
   (`DistributionDomainName`); `api.` A to API Gateway regional, us-east-2 (`ApiRegionalDomainName`). Until step 4,
   `<site>` gives a TLS error. Go on when `GET https://api.finding-tracker.nube-segura.com/api/state` answers 401. Then
   delete the temporary certificate.
4. Set `SiteStage` to `both`, merge, `deploy`, `apply`. Then change the start URL of the SAML application to
   `https://<site>/` and sign in from the tile. Audience and ACS URL do not change.
5. Close the tabs still open at the AWS name, then set `SiteStage` to `own`.

**Back:** the previous stage, one at a time. Before `both` to `prepare`, put the start URL back. A change of
`SiteDomainName` replaces certificates and names, which `deploy` blocks: it needs a design of its own.

The `cloudfront.net` name cannot be removed: after `own` it still loads the page, but its sign-in fails.

## The site was cut

More than the threshold of `parameters/org.json` (1 GiB downloaded or 50,000 requests in 60 minutes) puts the alarm of
us-east-1 in ALARM, and `cutoff` disables the distribution. Two emails arrive: the alarm, and "findings tracker: site
disabled". Reception, history and scans go on.

**If the second email does not arrive in 10 minutes, the site was not cut: disable the distribution by hand**
(CloudFront console, distribution of the portal, Disable). The same applies to an email of the alerts topic with a JSON
record that names `fnc-useast2-fndtrack-cutoff-org`: the cut failed after its two retries. A retry that finds the site
already disabled sends nothing, so also check the console when in doubt.

To enable it again:

1. Look at the metrics of the distribution (`Requests`, `BytesDownloaded`, us-east-1).
2. Wait until the alarm `alrm-useast1-fndtrack-siteabuse-org` is OK, one hour at most: while it is in ALARM it does not
   fire again.
3. CloudFront console, the distribution, **Enable**. If the traffic goes on, it cuts again.

While it is disabled, `apply` neither publishes nor tests the site (run `deploy` and `apply` again after enabling it)
and does not execute the portal stack: an update could enable it without notice. **The same
holds for an update by any other way** (console, "Continue update rollback"): check `Enabled` after it.

## A report was not processed

Two alarms send an email. Fix the cause before reprocessing.

| Email | It means | Do |
|---|---|---|
| `processerrors` | One attempt of `process` failed. It may still succeed in one of its two retries | Read the log of the function, wait some minutes and look at the queue. Empty means a retry succeeded |
| `processfailed` | `sqs-useast2-fndtrack-process-dlq-org` holds at least one S3 event | Reprocess every message and empty the queue |

Limits of the notices. `processfailed` sends one email and stays in ALARM while a message is there. `processerrors`
returns to OK some minutes after the last failure; a failure while it is in ALARM sends nothing, and a throttled event
that expires counts in neither as a new error. So after any of the two emails, look at the whole queue.

A message **expires after 14 days**. The report stays in the bucket (365 days), but nobody is told again. To reprocess
without a message, write `event.json` by hand with the key of the report, then invoke as below:
`{"Records":[{"s3":{"object":{"key":"reports/<repository_id>/<tool>/<order>.json.gz"}}}]}`

## Reprocess from the failure queue

```bash
url=$(aws sqs get-queue-url --queue-name sqs-useast2-fndtrack-process-dlq-org --query QueueUrl --output text)
aws sqs receive-message --queue-url "$url" --visibility-timeout 300 --output json > message.json
jq -r '.Messages[0].Body' message.json > event.json
aws lambda invoke --function-name fnc-useast2-fndtrack-process-org --invocation-type Event \
  --cli-binary-format raw-in-base64-out --payload file://event.json out.json
```

Check the log of the function. Only when it succeeded, delete the message (`aws sqs delete-message` with its receipt
handle) and the three local files. If a newer report of the same repository and tool was processed first, this one
counts as late: it does not change the dates already recorded.

## A pending report that expired

A scan that was interrupted half written stays marked as pending in its stream, and every later scan of that stream
reads its report first. If it stays so for 365 days the lifecycle deletes the report, and **the stream is blocked until
an operator acts**.

- How it is noticed: every report of one repository and tool fails, `processerrors` and `processfailed` send their
  emails, and the log says `not_processed` with `StoreUnavailableError`. Other streams keep working.
- What to check: the key in the queue message gives repository and tool. With the break-glass role, read the item
  `PK = STATE`, `SK = <repository_id>#<tool>` and its `pending.order`; then look whether
  `reports/<repository_id>/<tool>/<that order>.json.gz` is still in the bucket. If it is, the cause is another one.

## Recovery of the table

Point-in-time recovery keeps 35 days. A restore always makes a **new table**, without the resource policy, point-in-time
recovery, deletion protection or tags: **add them before using it**.

1. Cut the reception (below), so that nothing new is processed.
2. Save the policy of the current table: `aws dynamodb get-resource-policy --resource-arn <table ARN>`.
3. Restore with the break-glass role to `tb-useast2-fndtrack-history-restore-org`:
   `aws dynamodb restore-table-to-point-in-time`.
4. At once, add the policy to the new table, with its ARN and the ARN of its indexes.
5. Compare. To put the data back, copy the wanted items into the current table with an operator role that the policy
   admits for writes (by default none: change the policy in a reviewed pull request). Do not delete the current table:
   CloudFormation owns it.
6. Delete the restored table when done.

## Rebuild the history from the reports

For an error of rules found later there is a rebuild (`scripts/rebuild.py`), which applies the stored reports again into
a new table. A rebuild also fills the finding count of older scans whose report still exists. The creation, the policy and the permissions of that table are not defined yet, so **it must not be used on
AWS**. For a loss or a bad write use the recovery above.

## Exceptions

`SecOps` manages the exceptions of Checkov and software findings in the portal, and the marks "false positive" and
"revoked". An exception has a last day, at most 180 days ahead; a mark has none. A change sends the email "Findings
tracker: exceptions changed", which names nothing: open the portal. Nothing deletes a record of these: "withdraw" and "undo" end it. Those of the hooks are in
"Exceptions of the hooks", below.

### Read the audit of an exception

In the portal, open the exception: its page lists each operation with who, when, before, after and the result. Records
are kept 365 days.

An operation that created nothing (a refused registration) has no page. With the break-glass role:

```bash
aws s3 ls s3://bckt-useast2-fndtrack-reports-<account-id>-org/audit/ --recursive --profile <profile>
aws s3 cp s3://bckt-useast2-fndtrack-reports-<account-id>-org/audit/<id>/<object>.json - --profile <profile>
```

Each operation has an `-intent.json`, written before the change, and a `-result.json` with `done`, `refused` or
`not_confirmed`. An intent without a result means that the change may have happened: look at the entry in the portal.

### The alarm `exceptions`

`alrm-useast2-fndtrack-exceptions-org` counts events of the log of `fnc-useast2-fndtrack-exceptions-org`. Read the log
around the time of the email. The `access` line of the same request has the route, the result and the reference.

| In the log | It means | Do |
|---|---|---|
| `result_not_written` | The answer was right, but the audit has only the intent | Compare the intent with the entry in the portal and write down the outcome |
| `email_not_sent` | The change may be in place and nobody got the email | Look at the last changes in the portal. Check the subscription of the alerts topic |
| `not_confirmed` | The write gave no answer: it may have changed | Look at the list or the entry. Repeat the operation only if it is not there |
| `unhandled_error` | A fault of the code; the page said "not confirmed" | Look at the entry, then fix the fault named by `error` |
| `platform.report` with a `status` other than `success` | The function ran out of time or memory before it could log | As `not_confirmed` |

The log never has the scope, the reason or a name. If the alerts topic itself fails, only the page and the log show it.

### Withdraw everything in an emergency

There is no command and no bulk action: only the exceptions function writes in the table.

1. **Make the scans strict at once:** "Cut the reception" below. The pipelines ask the same API: without an answer they
   compare with no exception. No report is received meanwhile.
2. **If the portal or a session is not trusted:** also "Cut the portal API". Nothing can then be written.
3. When the portal can be used, withdraw each exception and undo each mark, and open the reception again.
4. **To stop using exceptions for longer:** revert, by pull request, the two new functions and their routes. Keep the
   table, the statements and the lifecycle rule of `audit/`, and the log groups (the pipeline blocks their removal), and
   take out of the `DependsOn` of the table what the revert removes. Every finding is open again; records and audit stay.

### Table left behind after a failed deployment

The table of exceptions has deletion protection, so a rollback of the deployment that creates it cannot delete it, and
the next attempt fails with "already exists". The owner approves these steps:

1. With the break-glass role, check that it is empty:
   `aws dynamodb scan --table-name tb-useast2-fndtrack-exceptions-org --max-items 1`. If it has an item, never delete it:
   import it.
2. `aws dynamodb update-table --table-name tb-useast2-fndtrack-exceptions-org --no-deletion-protection-enabled`
3. `aws dynamodb delete-table --table-name tb-useast2-fndtrack-exceptions-org`
4. Delete any other empty leftover of the failed attempt with a fixed name (log groups), then `deploy` and `apply`.

### Table of Security Hub left behind after a failed deployment

`tb-useast2-fndtrack-sechub-org` has deletion protection too and is created last: a deployment that fails after it
exists can leave it empty, and the next attempt fails with "already exists". Follow the steps above with this table. Its
log group `/aws/lambda/fnc-useast2-fndtrack-sechub-org` is one of the leftovers of step 4.

A revert that keeps this table must also take `SechubFunction`, `SechubFunctionEventInvokeConfig` and
`SechubDeadLetterQueuePolicy` out of its `DependsOn`. A table restored from point-in-time recovery has no resource
policy, point-in-time recovery, deletion protection or tags: add them before using it.

### Restore of the table of exceptions

Point-in-time recovery keeps 35 days. The new table has no resource policy, point-in-time recovery, deletion protection
or tags.

1. Stop new changes: "Cut the portal API".
2. With the break-glass role, `aws dynamodb restore-table-to-point-in-time` to
   `tb-useast2-fndtrack-exceptions-restore-org`.
3. Before anything else, add to it the policy of the current table (with its new ARN), protection and recovery.
4. `PutItem` on the current table is denied to everybody but the function. In a reviewed pull request, add the
   break-glass role to the statement `DenyWriteItems` of the table (and to its test), `deploy` and `apply`.
5. Copy the wanted items back with the break-glass role. Items cannot be deleted: a later record stays unless it is
   overwritten.
6. Revert the pull request, deploy again and delete the restored table.

### A busy Monday

When many repositories scan at the same minute, a scan can run **strict** and stop for a finding that was accepted. The
reception alarms `ingest5xx` and `ingestcalls` can also fire without a fault.

- Run the stopped job again.
- Give each repository its own minute in its schedule.
- If it keeps happening, ask AWS to raise the quota of functions that run at once in the account.

### Exceptions of the hooks

`SecOps` registers, changes and withdraws the exceptions of the hooks in the portal (`HooksExceptions` is `write` in
`parameters/org.json`). Their table and its key are in another account, and the hooks repository grants the access.

- **Register.** One request and one email for each account and Region, at most 10 at a time. It applies at once.
- **Change** the last day or the reason of one that is in force. **Register again** an expired one.
- **Withdraw.** It deletes the record, and the next deployment of the stack can be blocked. An entry that the hooks do
  not use can only be withdrawn.

The command of the hooks repository stays for emergencies, and keeps its own audit. It is also needed for a control
that `config/hook-controls.json` does not have yet, until a pull request here adds it
(`scripts/refresh_hook_controls.py`), and for records that the portal cannot read ("1 exception cannot be shown").

#### "This exception changed. These are its present values."

Another person, or the command, wrote the record after the page showed it, or it expired meanwhile. Nothing was written.
Read the values on the page and, if the change or withdrawal is still wanted, repeat it. If the record was removed
meanwhile, the page shows it as withdrawn when the portal has its audit, and says that it does not exist when not.

A registration over one that is in force is refused too: "An equal exception is in force until ...". Change that one.

#### A change whose answer was lost

The function reads the record again. If the write is there, the page shows it as done. If not, it says "Not confirmed.
It may have been saved": the audit has `not_confirmed`, the email is sent and the alarm `exceptions` fires.

- Change or withdrawal: the page loads the entry again. Look at it after a moment, as the write may still be applied, and
  repeat it only if it is not there.
- Registration: use "Try again". It registers only where no exception is in force, so it never makes a second one. "An
  equal one is in force" may then be the one of the lost answer: open it and look at it.

#### "Nothing changed. Try again." every time

This does not raise the alarm `exceptions`. Look at the `access` line of the request in `/aws/lambda/fnc-useast2-fndtrack-exceptions-org`.
The policies of the table and of the key in the hooks repository must still allow
`iamr-useast2-fndtrack-exceptions-org`, and the secret `HOOKS_TABLE_KEY_ARN` of the environment `infra` must be the ARN
of the key that the table uses today (one line). A refused use of the key also shows in CloudTrail.

#### Back to `read` or `off`

Set `HooksExceptions` in `parameters/org.json` in a pull request, merge, `deploy` and `apply`. The records and the
command are not touched.

- `read`: the portal lists them and no longer writes them.
- `off`: they leave the portal, with their permissions and settings. The secret is then not required.

#### The list is incomplete

"Exceptions of hooks are not available now. The list is incomplete." means that the table could not be read. The rest of
the list is complete, and the hooks do not depend on the portal. Look at:

1. `hooks_unavailable` in the log group `/aws/lambda/fnc-useast2-fndtrack-findings-org`. It does not give the reason.
2. The secret, as above. After a change of it, `deploy` and `apply`.
3. The hooks repository: the policies of the table and of the key still allow the role
   `iamr-useast2-fndtrack-findings-org`.

## Cut the reception

To stop abuse, disable the default address of the API. Every request then gets 404, the questions of the pipelines
included. Tried on the reception on
2026-12-28: the cut acts in about 2 seconds; after reopening, normal answers return in about 4 seconds, and the
configuration of the API is the same as before.

```bash
aws apigatewayv2 update-api --profile <profile> --region us-east-2 \
  --api-id <id of apig-useast2-fndtrack-ingest-org> --disable-execute-api-endpoint
```

To open it again, run the same command with `--no-disable-execute-api-endpoint`. The requests received during the cut
are neither counted nor logged, so the alarm returns to OK: that does not mean that the abuse ended.

While it is cut, the sending step of each pilot does not retry: it warns that the report was not sent and the job stays
green. The next run sends the state again.

The template does not set this property: after a deployment made during a cut, check it.

```bash
aws apigatewayv2 get-api --profile <profile> --region us-east-2 --api-id <id> --query DisableExecuteApiEndpoint
```

## Cut the portal API

By `SiteStage`:

| Stage | AWS address | `api.finding-tracker.nube-segura.com` |
|---|---|---|
| `prepare`, `both` | Disable it | Change the key of the mapping |
| `own` | Already closed | Change the key of the mapping |

**AWS address:** the commands of the reception, with the id of `apig-useast2-fndtrack-portal-org`.

**Own name:** give the mapping a random key, so that the root of the name leads nowhere and the stack keeps its resource.

```bash
aws apigatewayv2 get-api-mappings --profile <profile> --region us-east-2 \
  --domain-name api.finding-tracker.nube-segura.com
aws apigatewayv2 update-api-mapping --profile <profile> --region us-east-2 \
  --domain-name api.finding-tracker.nube-segura.com --api-mapping-id <mapping id> --api-id <api id> \
  --api-mapping-key "off-$(openssl rand -hex 8)"
```

To open it again, run the second command with `--api-mapping-key ""`. If the key cannot be changed, delete the mapping
(`delete-api-mapping`); the stack then names a mapping that no longer exists, and it is created again by a pull request
that renames its logical ID in the template.

While the API that the site uses is cut, the site opens without data and the smoke test of `apply` fails. During a cut do
not run `apply`. After any deployment, check both:

```bash
aws apigatewayv2 get-api --profile <profile> --region us-east-2 --api-id <id> --query DisableExecuteApiEndpoint
aws apigatewayv2 get-api-mappings --profile <profile> --region us-east-2 \
  --domain-name api.finding-tracker.nube-segura.com
```

## Remove an object or empty a bucket

Only to remove the system, or a report that must not exist. **It cannot be undone.** The bucket policy lets no
principal delete objects (statement `DenyDeleteObjects`), so the policy changes first, by deployment.

1. In a pull request, remove the statement `DenyDeleteObjects` from `templates/core.yaml` and its two rows
   (`s3:DeleteObject`) from `tests/test_core_template.py`. Merge, `deploy`, `apply`.
2. Delete the object with all its versions, or use "Empty" for the whole bucket.
3. At once, revert the pull request and deploy again.

With the stack already deleted, the retained policy is edited by hand in the console.
The lifecycle rules are not affected by that statement: reports leave after 365 days on their own.

## Known limits

- A change of the budget notices (80 % or 100 %) replaces the budget, and its fixed name collides: change the name in
  the same edit.
- Whoever can read the function configuration sees the names of the private repositories.
- CloudFormation does not detect drift in the table policies: after each deployment compare the output of
  `aws dynamodb get-resource-policy`, for the three tables, with the template.
