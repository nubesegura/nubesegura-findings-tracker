# Architecture - Findings Tracker

> **Status:** design of the first version (draft). The core, portal and edge stacks are deployed (2026-12-26), with stage S3 (2026-12-28); the rows of the own address (AD) are deployed (2026-12-28); the stage in use is `SiteStage` in `parameters/org.json`. The exceptions and the API of the pipelines (rows EX) are deployed (2026-12-31).

The findings tracker receives the security scan reports of the repositories, keeps the history of each finding and shows it, behind login, to the security team. That team also manages there the exceptions, and each repository can ask for its own. Diagrams (drafts): [components](architect_components.png) and [layers](architect_layers.png); sources in `architect_components.drawio`, `architect_layers.drawio` and `scripts/diagrams/`.

## How it works

1. A job in each repository runs a complete scan of the branch registered for it (`main` or `develop`) and keeps only a list of allowed fields. It also says what it looked at.
2. It sends the report with the OIDC token of GitHub Actions. API Gateway verifies the token; the reception function checks the repository, its registered branch, the event and the content.
3. The report is stored in a private bucket. That starts the processing function.
4. The processing function compares the report with the open findings and records what appeared, what was solved and what came back. A finding closes only if the scan evaluated it and did not find it.
5. A website on CloudFront. The user signs in with IAM Identity Center through Cognito, and each function reads the groups of the user live, on every call, before it answers.

## Exceptions

- `SecOps` registers exceptions of Checkov and software findings, with a last day at most 180 days ahead, and marks findings "false positive" or "revoked", which have none. A covered finding shows as accepted, false positive or revoked, and its deadline pauses.
- All writes are in one function. It checks the session, the live group and the origin of the request, writes an audit record, makes one conditional write, writes the result and sends an email that names nothing. If the audit cannot be written, nothing changes.
- The audit is in the reports bucket under `audit/`: that function only creates objects there, nobody overwrites or deletes them, and the portal shows them in the page of the exception. The records of the table are never deleted; they end.
- The reading functions read the exceptions and decide what covers each finding when they are asked, so an expiry needs no scan.
- `SecOps` also registers, changes and withdraws here the exceptions of the CloudFormation hooks, whose table is in another account; a withdrawal deletes the record. Each write is conditional on the record that was shown, and follows the same audit and email. The command of the hooks repository stays for emergencies (see the [runbook](runbook.md), "Exceptions of the hooks").

## API of the pipelines

1. A scan asks `GET /v1/exceptions?tool=<tool>` on the reception API, with a token of GitHub Actions of an audience of its own: that token cannot send a report, and the one that sends cannot ask.
2. The function takes the repository only from the numeric IDs of the token, accepts it only if it is registered and the event is `push`, `schedule`, `workflow_dispatch` or `pull_request`, and returns its exceptions in force, without reasons or authors.
3. The scan compares its findings with the answer. Without a usable answer it compares with no exception.

## Decisions

| # | Decision | Reason | Alternatives rejected |
|---|---|---|---|
| D1 | HTTP API with a JWT authorizer for the GitHub token | The code receives the verified claims, and no repository gets AWS credentials | IAM role with GitHub federation; own verification code |
| D2 | The report goes in the request, compressed, with a limit | Small reports; one way in, always checked | Short-lived S3 upload address |
| D3 | Reception and processing are separate functions | A stored report is never lost and can be processed again | One function; an SQS queue, polled all day |
| D4 | One DynamoDB table; changes in transactions with a version check | No partial result and no lock service | One table per entity; FIFO queue |
| D5 | Order by run number of the signed token | A late report never changes the state | Order of arrival |
| D6 | The line is not part of the identity, and the identity has a version | A moved finding keeps its dates; the rule can change later | Fingerprints of each tool |
| D7 | Random identifier in the address of a finding | It reveals nothing and cannot be guessed | A hash of repository, file and rule |
| D8 | Only allowed fields leave the repository, and the reception checks again | Secret values never arrive | Sending the complete file of the tool |
| D9 | Bucket policy and table policy deny everybody else | The data is readable only by the functions and the security team | Only identity policies |
| D10 | Encryption with keys that AWS manages (SSE-S3 in the site bucket, which holds only public files) | No other account reads the data; an own key is a fixed cost | Own KMS key |
| D12 | The website disables itself when its downloads pass a threshold | Limits the cost of an attack without a fixed charge | Web ACL; only a notice |
| D11 | No VPC and nothing that charges by the hour | Little load and a small budget | - |
| D13 | The writes of the portal are in one function apart | No function that reads holds a permission to write | Writes in the reading functions |
| D14 | Audit in the reports bucket, create only | The bucket already denies deletion and can require "create only" | A table; a log group |
| D15 | Exceptions of the pipelines on the reception API, with another audience | One public API; a token serves one purpose | Another API; one audience |

## Resource inventory

Names: `<acronym>-<region>-fndtrack[-<descriptor>]-org`. `<account-id>` is resolved at deployment. Every resource that accepts tags has `team-owner=nube-segura`, `project-name=nubesegura-findings-tracker`, `app-name=findings-tracker`, `repo-name=nubesegura-findings-tracker` and `env-type=org`. There is one environment.

**When:** S1, S2, S3 = stage; AD = own address, after S3; EX = exceptions.

### Stack `stk-useast2-fndtrack-core-org` (us-east-2)

| Resource | Type | Planned name | Key settings | When |
|---|---|---|---|---|
| Reports bucket | `AWS::S3::Bucket` | `bckt-useast2-fndtrack-reports-<account-id>-org` | `reports/`; private, SSE-KMS with the AWS managed key and bucket key, versioning, 365 days on `reports/` and on `audit/` (audit of the exceptions), 1 day on the retired `summary/`, old versions 1 day; retained | S1 |
| Reports bucket policy | `AWS::S3::BucketPolicy` | - | TLS required; closed list of principals; the security team reads no object directly; `audit/` is create only | S1, EX |
| Access log bucket | `AWS::S3::Bucket` | `bckt-useast2-fndtrack-accesslogs-<account-id>-org` | Private, SSE-S3, versioning, 90 days | S1 |
| History table | `AWS::DynamoDB::Table` | `tb-useast2-fndtrack-history-org` | On demand, `PK` and `SK`, index `gsi1`, AWS managed KMS key, recovery 35 days, deletion protection, resource policy for the table and its index; retained | S1 |
| Exceptions table | `AWS::DynamoDB::Table` | `tb-useast2-fndtrack-exceptions-org` | On demand, `PK` and `SK`, AWS managed KMS key, recovery 35 days, deletion protection, resource policy: one function writes, nobody updates or deletes; retained; created last | EX |
| Reception API | `AWS::ApiGatewayV2::Api` | `apig-useast2-fndtrack-ingest-org` | HTTP API: `POST /v1/reports` and `GET /v1/exceptions` | S1, EX |
| Reception authorizer | `AWS::ApiGatewayV2::Authorizer` | `apiga-useast2-fndtrack-ingest-org` | JWT, issuer of GitHub Actions, own audience | S1 |
| Pipeline authorizer | `AWS::ApiGatewayV2::Authorizer` | `apiga-useast2-fndtrack-pipeline-org` | JWT, issuer of GitHub Actions, another audience | EX |
| Reception stage | `AWS::ApiGatewayV2::Stage` | `$default` | 2 requests per second, burst 50; `GET /v1/exceptions` 5 per second, burst 50; JSON access log | S1, EX |
| Reception function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-ingest-org` | Python 3.14, arm64, 512 MB, 15 s | S1 |
| Processing function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-process-org` | Python 3.14, arm64, 512 MB, 120 s; started by objects in `reports/`; 2 retries, then the failure queue | S1 |
| Pipeline function, role, log group and resource policy | `AWS::Serverless::Function`, `AWS::IAM::Role`, `AWS::Logs::LogGroup`, `AWS::Lambda::ResourcePolicy` | `fnc-`, `iamr-useast2-fndtrack-pipeline-org` | Python 3.14, arm64, 256 MB, 10 s; only queries the exceptions table; only its route invokes it; logs 90 days, retained | EX |
| Registry layer | `AWS::Serverless::LayerVersion` | `lyr-useast2-fndtrack-registry-org` | `config/repositories.json` at `/opt` for its functions; a change of the list publishes a new version | S1 |
| Function roles | `AWS::IAM::Role` | `iamr-useast2-fndtrack-{ingest,process}-org` | One per function, permissions boundary | S1 |
| Failure queue | `AWS::SQS::Queue` | `sqs-useast2-fndtrack-process-dlq-org` | SSE-SQS, 14 days, TLS required | S1 |
| Function logs | `AWS::Logs::LogGroup` | `/aws/lambda/fnc-useast2-fndtrack-{ingest,process}-org` | 90 days, no content | S1 |
| Reception access log | `AWS::Logs::LogGroup` | `lg-useast2-fndtrack-ingest-access-org` | 90 days, no token | S1 |
| Alerts topic and subscription | `AWS::SNS::Topic`, `Subscription` | `sns-useast2-fndtrack-alerts-org` | Email from a `NoEcho` parameter, TLS required | S1 |
| Alarms | `AWS::CloudWatch::Alarm` | `alrm-useast2-fndtrack-{processfailed,processerrors,ingest5xx,ingestcalls}-org` | Free AWS metrics only | S1 |
| Monthly copy of the table | `AWS::Backup::BackupVault`, `BackupPlan`, `BackupSelection`, `AWS::IAM::Role` | `bkv-useast2-fndtrack-history-org`, `bkp-useast2-fndtrack-history-org`, `iamr-useast2-fndtrack-backup-org` | Kept one year | At most 335 days after the first real report |
| Budget | `AWS::Budgets::Budget` | `bdg-useast2-fndtrack-monthly-org` | USD 5 by the tag `project-name`, 80 % and 100 % | S1 |

### Stack `stk-useast2-fndtrack-portal-org` (us-east-2)

Template `templates/portal.yaml`, deployed. The rows of stage S3 are deployed (2026-12-28); those of the own address (AD) are deployed (2026-12-28).

| Resource | Type | Planned name | Key settings | When |
|---|---|---|---|---|
| Site bucket | `AWS::S3::Bucket` | `bckt-useast2-fndtrack-site-<account-id>-org` | Private, SSE-S3, versioning, old versions 30 days, incomplete uploads 7 days | S2 |
| Site bucket policy | `AWS::S3::BucketPolicy` | - | Only this distribution reads; TLS required | S2 |
| Origin access control | `AWS::CloudFront::OriginAccessControl` | `oac-useast2-fndtrack-site-org` | Always signs, SigV4 | S2 |
| Distribution | `AWS::CloudFront::Distribution` | `cfd-useast2-fndtrack-org` (tag `Name`) | HTTPS, `PriceClass_100`, the site bucket and the portal API as origins, `/api/*` without cache, geographic block list | S2 |
| Response headers policy | `AWS::CloudFront::ResponseHeadersPolicy` | `rhp-useast2-fndtrack-org` | CSP, HSTS, no framing | S2 |
| User pool | `AWS::Cognito::UserPool` | `cgnp-useast2-fndtrack-org` | Lite, no registration, user names with case, deletion protection; retained | S2 |
| SAML provider | `AWS::Cognito::UserPoolIdentityProvider` | `IdentityCenter` | Metadata address from a `NoEcho` parameter | S2 |
| App client | `AWS::Cognito::UserPoolClient` | `cgnc-useast2-fndtrack-org` | Public, code with PKCE, scope `openid`, one provider, exact callback and logout addresses, access and ID tokens of 5 minutes, refresh token of 60 minutes with revocation | S2 |
| Login domain | `AWS::Cognito::UserPoolDomain` | Prefix, set as a parameter | Hosted login, classic version | S2 |
| Portal API | `AWS::ApiGatewayV2::Api` | `apig-useast2-fndtrack-portal-org` | HTTP API: `GET` routes to the state, findings and report functions; `POST` routes to the exceptions function | S2, EX |
| Portal authorizer | `AWS::ApiGatewayV2::Authorizer` | `apiga-useast2-fndtrack-portal-org` | JWT of the user pool, on every route | S2 |
| Portal integrations, routes and permissions | `AWS::ApiGatewayV2::Integration`, `Route`, `AWS::Lambda::Permission` | - | Each route invokes its function; each permission admits only one route | S2, S3, EX |
| Edge guard of the API | `AWS::CloudFront::Function` | `cff-useast2-fndtrack-api-guard-org` | On `/api/*`: `GET`, and `POST` on the listed paths with a declared body of 1 to 8192 bytes | EX |
| Exceptions function, role and log group | `AWS::Serverless::Function`, `AWS::IAM::Role`, `AWS::Logs::LogGroup` | `fnc-`, `iamr-useast2-fndtrack-exceptions-org` | Python 3.14, arm64, 512 MB, 15 s; the only writer of the portal: puts in the exceptions table; reads, puts and deletes one item of the table of the hooks, with its key only through DynamoDB; creates audit objects, publishes in the alerts topic; logs 90 days, retained | EX |
| Resource policy of the exceptions function | `AWS::Lambda::ResourcePolicy` | - | Its `POST` routes invoke it; every other invocation is denied | EX |
| Exceptions alarm and its metric filter | `AWS::Logs::MetricFilter`, `AWS::CloudWatch::Alarm` | `alrm-useast2-fndtrack-exceptions-org` | One custom metric: a change that failed or was not fully recorded | EX |
| Portal stage | `AWS::ApiGatewayV2::Stage` | `$default` | 2 requests per second, burst 20; JSON access log | S2 |
| Registry layer of the portal | `AWS::Serverless::LayerVersion` | `lyr-useast2-fndtrack-registry-portal-org` | The same `config/repositories.json` as the layer of the core stack | S2 |
| State function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-state-org` | Python 3.14, arm64, 512 MB, 15 s; `GET /api/state`, with the covered findings apart | S2, EX |
| Findings function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-findings-org` | The same; `GET /api/findings`, `/api/findings/{id}`, `/api/scans`, `/api/exceptions`, `/api/exceptions/{id}`, `/api/exception-form` | S3, EX |
| Report function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-report-org` | The same; `GET /api/scans/{repository_id}/{tool}/{order}/report` | S3 |
| Cut function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-cutoff-org` | Python 3.14, arm64, 256 MB, 120 s; disables the distribution and tells the alerts topic; 2 retries, then the failure record goes to the same topic | S2 |
| Cut permission | `AWS::Lambda::Permission` | - | Only the topic of `us-east-1` invokes the cut function | S2 |
| Cut role | `AWS::IAM::Role` | `iamr-useast2-fndtrack-cutoff-org` | Reads and updates only this distribution, publishes in the alerts topic; permissions boundary | S2 |
| Function roles | `AWS::IAM::Role` | `iamr-useast2-fndtrack-{state,findings,report}-org` | One per function, permissions boundary, live reads of the Identity Store; `state` queries only the states and the active findings of the history table, and the exceptions; `findings` also reads the exceptions and `audit/`, scans the table of the hooks and uses its key only through DynamoDB | S2, S3, EX |
| Logs | `AWS::Logs::LogGroup` | `/aws/lambda/fnc-useast2-fndtrack-{state,findings,report,cutoff}-org`, `lg-useast2-fndtrack-portal-access-org` | 90 days, no content; those of `state`, `findings`, `report` and the portal access are retained | S2, S3 |
| Alarms | `AWS::CloudWatch::Alarm` | `alrm-useast2-fndtrack-{portal5xx,portalcalls}-org` | Use the topic of the core stack | S2 |
| Certificate, domain and mapping of the portal API | `AWS::CertificateManager::Certificate`, `AWS::ApiGatewayV2::DomainName`, `ApiMapping` | `acm-useast2-fndtrack-portal-org` | TLS 1.2 minimum; `api.finding-tracker.nube-segura.com`; the AWS address closes in the site stage `own`; 2 expiry alarms (`alrm-useast2-fndtrack-portal-cert-{30,7}-org`) | AD |

### Stack `stk-useast1-fndtrack-edge-org` (us-east-1)

Template `templates/edge.yaml`, deployed. It takes the ID of the distribution from the portal stack.

| Resource | Type | Planned name | Key settings | When |
|---|---|---|---|---|
| Site alarm | `AWS::CloudWatch::Alarm` | `alrm-useast1-fndtrack-siteabuse-org` | More than 1 GB or 50,000 requests in 60 minutes; two metrics; `TreatMissingData: notBreaching`; CloudFront publishes its metrics only in this Region | S2 |
| Site topic, its policy and subscriptions | `AWS::SNS::Topic`, `TopicPolicy`, `Subscription` | `sns-useast1-fndtrack-siteabuse-org` | Email and cut function; only the site alarm and the two certificate alarms of the site publish; TLS required | S2 |
| Site certificate | `AWS::CertificateManager::Certificate` | `acm-useast1-fndtrack-org` | `finding-tracker.nube-segura.com`; CloudFront only accepts certificates of this Region; 2 expiry alarms (`alrm-useast1-fndtrack-site-cert-{30,7}-org`) | AD |

### Used, not created here

| Resource | Owner |
|---|---|
| Deploy role, permissions boundary, OIDC provider, API Gateway logs role, artifacts bucket | The account baseline repository of the organization |
| SAML application of the portal (created by hand in the Shared Services account: AWS allows it only in the console) | The owner, with the [runbook](runbook.md) |
| Assignment of `SecOps` to that application, groups and Identity Store | The identity repository of the organization |
| Rules, their severity and the scanner | The rules repository of the organization |
| Sending jobs | Each repository, with the action of this one |
| Table of the exceptions of the hooks, its key and the policies that let the portal read and write it | The hooks repository of the organization (another account) |
| DNS records | The DNS repository of the organization |
| Severity of the vulnerabilities | OSV, public service |
