# Architecture - Findings Tracker

> **Status:** design of the first version (draft). The core, portal and edge stacks are deployed (2026-12-26), with stage S3 (2026-12-28); the rows of the own address (AD) are deployed (2026-12-28, stage `prepare`).

The findings tracker receives the security scan reports of the repositories, keeps the history of each finding and shows it, behind login, to the security team. Diagrams (drafts): [components](architect_components.png) and [layers](architect_layers.png); sources in `architect_components.drawio`, `architect_layers.drawio` and `scripts/diagrams/`.

## How it works

1. A job in each repository runs a complete scan of `main` and keeps only a list of allowed fields. It also says what it looked at.
2. It sends the report with the OIDC token of GitHub Actions. API Gateway verifies the token; the reception function checks the repository, the branch, the event and the content.
3. The report is stored in a private bucket. That starts the processing function.
4. The processing function compares the report with the open findings and records what appeared, what was solved and what came back. A finding closes only if the scan evaluated it and did not find it.
5. Stage 1: it also writes a text page that the security team opens in the S3 console.
6. Stages 2 and 3: a website on CloudFront. The user signs in with IAM Identity Center through Cognito, and each function reads the groups of the user live before it answers.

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

## Resource inventory

Names: `<acronym>-<region>-fndtrack[-<descriptor>]-org`. `<account-id>` is resolved at deployment. Every resource that accepts tags has `team-owner=nube-segura`, `project-name=nubesegura-findings-tracker`, `app-name=findings-tracker`, `repo-name=nubesegura-findings-tracker` and `env-type=org`. There is one environment.

**When:** S1, S2, S3 = stage; AD = own address, after S3.

### Stack `stk-useast2-fndtrack-core-org` (us-east-2)

| Resource | Type | Planned name | Key settings | When |
|---|---|---|---|---|
| Reports bucket | `AWS::S3::Bucket` | `bckt-useast2-fndtrack-reports-<account-id>-org` | `reports/` and `summary/`; private, SSE-KMS with the AWS managed key and bucket key, versioning, 365 days on `reports/`, old versions 1 day; retained | S1 |
| Reports bucket policy | `AWS::S3::BucketPolicy` | - | TLS required; closed list of principals; the security team reads only `summary/*` | S1 |
| Access log bucket | `AWS::S3::Bucket` | `bckt-useast2-fndtrack-accesslogs-<account-id>-org` | Private, SSE-S3, versioning, 90 days | S1 |
| History table | `AWS::DynamoDB::Table` | `tb-useast2-fndtrack-history-org` | On demand, `PK` and `SK`, index `gsi1`, AWS managed KMS key, recovery 35 days, deletion protection, resource policy for the table and its index; retained | S1 |
| Reception API | `AWS::ApiGatewayV2::Api` | `apig-useast2-fndtrack-ingest-org` | HTTP API, one route: `POST /v1/reports` | S1 |
| Reception authorizer | `AWS::ApiGatewayV2::Authorizer` | `apiga-useast2-fndtrack-ingest-org` | JWT, issuer of GitHub Actions, own audience | S1 |
| Reception stage | `AWS::ApiGatewayV2::Stage` | `$default` | 2 requests per second, burst 50; JSON access log | S1 |
| Reception function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-ingest-org` | Python 3.14, arm64, 512 MB, 15 s | S1 |
| Processing function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-process-org` | Python 3.14, arm64, 512 MB, 120 s; started by objects in `reports/`; 2 retries, then the failure queue | S1 |
| Registry layer | `AWS::Serverless::LayerVersion` | `lyr-useast2-fndtrack-registry-org` | `config/repositories.json` at `/opt` for both functions; a change of the list publishes a new version | S1 |
| Function roles | `AWS::IAM::Role` | `iamr-useast2-fndtrack-{ingest,process}-org` | One per function, permissions boundary | S1 |
| Failure queue | `AWS::SQS::Queue` | `sqs-useast2-fndtrack-process-dlq-org` | SSE-SQS, 14 days, TLS required | S1 |
| Function logs | `AWS::Logs::LogGroup` | `/aws/lambda/fnc-useast2-fndtrack-{ingest,process}-org` | 90 days, no content | S1 |
| Reception access log | `AWS::Logs::LogGroup` | `lg-useast2-fndtrack-ingest-access-org` | 90 days, no token | S1 |
| Alerts topic and subscription | `AWS::SNS::Topic`, `Subscription` | `sns-useast2-fndtrack-alerts-org` | Email from a `NoEcho` parameter, TLS required | S1 |
| Alarms | `AWS::CloudWatch::Alarm` | `alrm-useast2-fndtrack-{processfailed,processerrors,ingest5xx,ingestcalls}-org` | Free AWS metrics only | S1 |
| Monthly copy of the table | `AWS::Backup::BackupVault`, `BackupPlan`, `BackupSelection`, `AWS::IAM::Role` | `bkv-useast2-fndtrack-history-org`, `bkp-useast2-fndtrack-history-org`, `iamr-useast2-fndtrack-backup-org` | Kept one year | At most 335 days after the first real report |
| Budget | `AWS::Budgets::Budget` | `bdg-useast2-fndtrack-monthly-org` | USD 5 by the tag `project-name`, 80 % and 100 % | S1 |

### Stack `stk-useast2-fndtrack-portal-org` (us-east-2)

Template `templates/portal.yaml`, deployed. The rows of stage S3 are deployed (2026-12-28); those of the own address (AD) are deployed (2026-12-28, stage `prepare`).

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
| Portal API | `AWS::ApiGatewayV2::Api` | `apig-useast2-fndtrack-portal-org` | HTTP API, only `GET`; the routes of the state, findings and report functions | S2 |
| Portal authorizer | `AWS::ApiGatewayV2::Authorizer` | `apiga-useast2-fndtrack-portal-org` | JWT of the user pool, on every route | S2 |
| Portal integrations, routes and permissions | `AWS::ApiGatewayV2::Integration`, `Route`, `AWS::Lambda::Permission` | - | Each route invokes its function; each permission admits only one route | S2, S3 |
| Portal stage | `AWS::ApiGatewayV2::Stage` | `$default` | 2 requests per second, burst 20; JSON access log | S2 |
| Registry layer of the portal | `AWS::Serverless::LayerVersion` | `lyr-useast2-fndtrack-registry-portal-org` | The same `config/repositories.json` as the layer of the core stack | S2 |
| State function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-state-org` | Python 3.14, arm64, 512 MB, 15 s; `GET /api/state` | S2 |
| Findings function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-findings-org` | The same; `GET /api/findings`, `/api/findings/{id}`, `/api/scans` | S3 |
| Report function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-report-org` | The same; `GET /api/scans/{repository_id}/{tool}/{order}/report` | S3 |
| Cut function | `AWS::Serverless::Function` | `fnc-useast2-fndtrack-cutoff-org` | Python 3.14, arm64, 256 MB, 120 s; disables the distribution and tells the alerts topic; 2 retries, then the failure record goes to the same topic | S2 |
| Cut permission | `AWS::Lambda::Permission` | - | Only the topic of `us-east-1` invokes the cut function | S2 |
| Cut role | `AWS::IAM::Role` | `iamr-useast2-fndtrack-cutoff-org` | Reads and updates only this distribution, publishes in the alerts topic; permissions boundary | S2 |
| Function roles | `AWS::IAM::Role` | `iamr-useast2-fndtrack-{state,findings,report}-org` | One per function, permissions boundary, live reads of the Identity Store; `state` queries only the states of the history table | S2, S3 |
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
| DNS records | The DNS repository of the organization |
| Severity of the vulnerabilities | OSV, public service |
