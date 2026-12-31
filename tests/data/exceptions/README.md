# Answers of the exceptions API (design 3.1)

Invented data, read by the tests of the backend and of the site. "Now" is `2030-01-21T12:00:00+00:00`.

| File | Answer |
|---|---|
| `list.json` | `GET /api/exceptions`; `state`: `in_force`, `expired`, `withdrawn`, `undone` (`not_valid` only for hooks) |
| `detail.json` | `GET /api/exceptions/{id}`: the entry, its `findings` and its `audit`, oldest first |
| `form.json` | `GET /api/exception-form` |
| `review.json` | `POST /api/exceptions/review` |
| `writes.json` | Answers of the writes, by operation; only they carry `notice` |
| `requests.json` | Bodies of the writes |
| `errors.json` | Every refusal, with its status |
| `findings_open.json`, `findings.json`, `findings_revoked.json` | `GET /api/findings` without `state` (only open ones), `?state=accepted` and `?state=revoked` |
| `finding.json` | `GET /api/findings/{id}`: `cover`, `days_left` and the new history events |
| `state.json` | `GET /api/state` with `no_open_findings` and `covered` |

- `scope` of a mark says its tool by its keys: `commit` is gitleaks, `package` is pip-audit, else Checkov.
- `days_left` of an entry: days from today to `last_day`, only while in force. Of a finding: days of its deadline
  that remain, negative when overdue, `null` without a deadline or once solved.
- `type` of a history event: `opened`, `reopened`, `solved`, `accepted`, `date_changed`, `expired`, `withdrawn`,
  `false_positive`, `revoked`, `undone`, `count_exceeded` (the place of the finding got more results than its mark
  counted: it is open again). `until` is set for `accepted` and `date_changed`.
- `count` of `GET /api/findings/{id}`: the results that a mark of this finding would cover, itself included (1 for
  pip-audit); `null` once solved.
- `result` of an audit record: `done`, `refused`, `not_confirmed`, or `null` when only the intent was written.
  `action`: `register`, `change`, `withdraw`, `mark`, `undo`.
- Words of `fields` in `not_valid`: `required`, `format`, `wildcard`, `not_a_date`, `before_first_date`,
  `after_last_date`, `multiline`, `combined_emoji`, `hidden_character`, `too_short`, `too_long`, `unknown_field`,
  `too_many`.
- `finding` of `POST /api/marks` is the object that a scan prints, with exactly: `version`, `repository_id`, `tool` and,
  for gitleaks `rule`, `file`, `commit`, `line`, `count`; for pip-audit `file`, `package`, `identifiers` and optional
  `versions`; for Checkov `rule`, `file`, `resource`, `count`. Anything else: `{"finding": "format"}`.
