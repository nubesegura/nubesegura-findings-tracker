# Answers of the routes with ECR images (spec 007, "Contract with the site")

Invented data, read by the tests of the backend and of the site. "Now" is `2030-01-21T12:00:00+00:00`.

| File | Answer | Screen or refusal |
|---|---|---|
| `state.json` | `GET /api/state` | Repositories: `demo-shop` finished (coverage note), `demo-batch` failed without image, `demo-ledger` old, `demo-portal` never scanned; `demo-tools` is not registered for `ecr` |
| `findings.json` | `GET /api/findings?tool=ecr` | Findings filtered by the tool, with data: every severity, two images |
| `findings_none.json` | The same with `repository=900003` | Findings filtered by the tool, empty, with the coverage note |
| `findings_all.json` | `GET /api/findings` | All tools: `image` is `null` for the others |
| `findings_informational.json` | `?severity=informational` | The new severity filter |
| `findings_solved.json` | `?tool=ecr&state=solved` | Closed findings, both causes |
| `finding_open.json` | `GET /api/findings/{finding_id}` | Finding: open critical CVE, with "View CVE" |
| `finding_informational.json` | The same | Finding: informational, without package; its identifier only looks like a CVE, so no link |
| `finding_not_reported.json` | The same | Finding: "No longer reported" (`cause` of the closing event is `null`) |
| `finding_image_retired.json` | The same | Finding: "Image no longer published" (`cause` `image_retired`) |
| `finding_reopened.json` | The same | Reopened and "Overdue", with two versions of the package |
| `finding_other_tool.json` | The same, for `pip-audit` | The new fields are `null`; same package and CVE as `finding_open.json`, which nothing covers |
| `scans.json` | `GET /api/scans?tool=ecr` | Scans: failed with each reason, and "No findings" (`demo-ledger`) with the coverage note; `next` is not null |
| `exception_form.json` | `GET /api/exception-form` | Form of an exception: `ecr` is never in `tools` |
| `requests.json` | Bodies of the writes that are refused | See `errors.json` |
| `errors.json` | Every refusal, with its status | See below |

## Refusals

| Name | Request |
|---|---|
| `bad_request`, `unauthorized`, `forbidden`, `not_found`, `unavailable` | Any read of the portal, as today |
| `mark_image_finding` | `POST /api/marks` with the identifier of an image finding |
| `mark_printed_image_finding` | `POST /api/marks` with a pasted finding of tool `ecr` |
| `register_type_ecr` | `POST /api/exceptions` and `POST /api/exceptions/review` with `type` `ecr` |
| `pipeline_question_ecr` | The question of a pipeline with `tool=ecr` |

## Values

- Repositories: `demo-shop` 900001, `demo-batch` 900002, `demo-ledger` 900003, `demo-portal` 900004, `demo-tools`
  900005. Registered tools: `demo-shop` `pip-audit` and `ecr`; `demo-tools` `gitleaks`; the others only `ecr`.
- `finding_id` is 32 characters of `0-9a-f`. A date is `yyyy-mm-ddThh:mm:ss+00:00`.
- `severity`: `critical`, `high`, `medium`, `low`, `informational`, or `null` ("No severity").
- `reason` of a tool in the state: only for a failed last scan of `ecr`. `old_since`: only over 48 hours.
- Failed scans of `ecr`: `no_image`, `timeout`, `scan_failed`, `image_not_supported`, `old_result`,
  `incomplete_result`, `too_large`, `registry_unreadable`; `setup_failed` and `tool_error` show only "Scan failed".
- The image of a closed finding (`image_commit`, `image_digest`, `image_scanned_at`) is the last one that had it.
