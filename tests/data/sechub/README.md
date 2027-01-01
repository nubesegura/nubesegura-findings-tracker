# Answers of the Security Hub routes (design 7)

Invented data, read by the tests of the backend and of the site. "Now" is `2030-01-21T12:00:00+00:00`; every account
ID is `000000000000`, so every `id_ending` is `0000`.

| File | Answer |
|---|---|
| `accounts.json` | `GET /api/accounts`: `with_findings` (one without a name), `not_scanned`, `no_open_findings`, `no_findings` |
| `accounts_old.json` | The same, with a report over 26 hours old |
| `accounts_report_failed.json` | The last report could not be used: the accounts without open findings are `scan_failed` |
| `accounts_list_failed.json` | The list of reports could not be read |
| `accounts_no_report.json` | No report read yet |
| `accounts_first_failed.json` | No report read yet and the first one could not be used |
| `failures.json` | `GET /api/failures` without `state`: open and reopened |
| `failures_suppressed.json`, `failures_solved.json` | `?state=suppressed` and `?state=solved` |
| `failures_none.json` | No failure meets the filters; `regions` and `controls` stay |
| `failures_no_report.json` | `GET /api/failures` before the first report |
| `failure_open.json` | `GET /api/failures/{finding_id}`: open, overdue, with a repository |
| `failure_reopened.json` | Reopened after its control complied |
| `failure_not_evaluated.json` | Open and not evaluated; its history has every event of an open one |
| `failure_suppressed.json` | Suppressed: its deadline is paused |
| `failure_not_reported.json`, `failure_complies.json` | Solved, with each cause |
| `errors.json` | Every refusal, with its status |

- The five states of an account never come together: after a failed reading none is `not_scanned`,
  `no_open_findings` or `no_findings`.
- `ref` and `finding_id` are 32 characters of `0-9a-f`. `next` is opaque, sent back as `cursor`.
- A date is `yyyy-mm-ddThh:mm:ss+00:00`.
- `failed_reading.reason`: `unreadable`, `not_valid`, `too_large`, `unknown_version`, `no_findings`.
- `severity`: `critical`, `high`, `medium`, `low`, `informational`.
