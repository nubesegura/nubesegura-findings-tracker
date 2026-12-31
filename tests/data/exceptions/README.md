# Answers of the exceptions API (design 3.1)

Invented data, read by the tests of the backend and of the site. "Now" is `2030-01-21T12:00:00+00:00`.

| File | Answer |
|---|---|
| `list.json` | `GET /api/exceptions`; `state`: `in_force`, `expired`, `withdrawn`, `undone` (`not_valid` only for hooks) |
| `detail.json` | `GET /api/exceptions/{id}`: the entry, its `findings` and its `audit`, oldest first |
| `hooks_list.json` | `GET /api/exceptions` with the hooks on and writable: one entry of each state (only hooks here; they come mixed with the others) |
| `hooks_detail.json` | `GET /api/exceptions/{id}` of a hook: no `findings` |
| `hooks_writes.json` | Answers of register, change and withdraw of a hook |
| `hooks_requests.json` | Bodies of those writes; `change` and the withdrawal add `version` and `scope` of the entry shown |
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

## Hooks

- `type` `hook`, `id` `h` and 32 hex, `version` opaque. `repository_id`, `repository`, `findings_count`, `updated_at`
  and `updated_by` are `null`.
- `scope`: `account_id` and `exception_key` (send these two back as they are), plus `region`, `stack_name`, `control`
  and `logical_id` (`null` = complete stack; all four `null` for a key that the hooks never ask for, see below).
- `last_day`, `reason`, `created_at` and `created_by` can be `null` in a record written outside the portal.
- `state`: `in_force` (change, withdraw), `expired` (register again, withdraw), `not_valid` (only withdraw);
  `withdrawn` only in the answer of a withdrawal.
- `hooks` of the list: `off`, `ok`, or `unavailable` (the table could not be read: the list is incomplete).
- `hooks_writable` of the list: `true` only with `HOOKS_EXCEPTIONS` `write`. If it is not, the site shows the hook
  entries and offers no write: they are managed with the command.
- `warning` `nested_stack_name`: only in the answer of a registration (`hooks_writes.json`, `register_nested`). It was
  stored, but the hooks look up a nested stack without its random ending. There is no review, so the site must warn
  before it sends: the `stack_name` that it sends, when it matches `.+-[A-Za-z0-9]+-[A-Z0-9]{8,14}` as a whole and is not an
  instance of a StackSet (`StackSet-.+-` and a UUID in lower case). Warn and allow: a root stack can have such a name.
- A key that the hooks never ask for is `not_valid`, with `region`, `stack_name`, `control`, `logical_id` `null`: not
  four parts; a stack name that is not valid or keeps the UUID of a StackSet; for a control of
  `config/hook-controls.json`, a Region that it does not have, a logical ID where it covers the complete stack, or none
  (or one that is not letters and digits) where it does not. An unknown control is taken as it is.
- `HOOKS_EXCEPTIONS` `off` or missing turns the hooks off.
- There is no review of a hook: `POST /api/exceptions/review` refuses `type` `hook`.
- A withdrawal of one that is gone is 404. 409 `changed` and `duplicate` are as in `errors.json`; the `duplicate`
  of a hook also says the `state` of the record that is there (`hooks_writes.json`, `duplicate_not_valid`):
  `not_valid` can only be withdrawn.
- The detail of a hook whose record is gone is built from its audit, with `state` `withdrawn`; without an audit that
  shows that it existed, 404. The list never has it.
