#!/usr/bin/env bash
# Change sets of the core stack. Usage: bash scripts/changesets.sh <guard|mask|require_plan_id|check_run|plan|apply> [plan]
# The logs and the summary are public: the answers of AWS and SAM go to files that are never printed or uploaded. Only
# logical IDs, resource types, actions, states and kinds of error are shown.
set -euo pipefail
readonly REGION=us-east-2
readonly SECRETS=(ROLE_ARN ALERT_EMAIL SECOPS_ROLE_SUFFIX BREAK_GLASS_ROLE_NAME PRIVATE_REPOSITORY_NAMES)
cd "$(dirname "${BASH_SOURCE[0]}")/.."
die() { echo "::error::$*" >&2 && exit 1; }
say() { echo "$*" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
config() { # config <key>: a deploy parameter of samconfig.toml
  python3 -I -c 'import sys, tomllib
print(tomllib.load(open("samconfig.toml", "rb"))["core"]["deploy"]["parameters"][sys.argv[1]])' "$1"
}
cfn() { aws cloudformation "$@" --stack-name "$(config stack_name)" --region "$REGION"; }
report() { # Reasons and physical IDs can hold ARNs: only names and kinds of error.
  echo "::error::The operation failed. Read the reason in the CloudFormation console."
  # A closed list: any other word could be a piece of a private value that the mask does not cover.
  local known='ValidationError|AccessDenied|AccessDeniedException|AlreadyExistsException|ChangeSetNotFound'
  known+='|InsufficientCapabilitiesException|InvalidChangeSetStatus|LimitExceededException|Throttling'
  known+='|ThrottlingException|ExpiredToken|NoSuchBucket|NoSuchKey|EndpointConnectionError|NoCredentialsError'
  grep -ohwE "$known" "$RUNNER_TEMP/aws.log" | sort -u || true
  cfn describe-stacks --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true
  cfn describe-stack-events --max-items 40 --output text \
    --query "StackEvents[?contains(ResourceStatus,'FAILED')].[LogicalResourceId,ResourceStatus]" 2>/dev/null || true
  exit 1
}
# The environment is created by the owner and must allow only main.
guard() {
  local api="repos/${GITHUB_REPOSITORY:?}/environments/infra" environment branches
  environment="$(gh api "$api")" || die "The environment infra cannot be read"
  jq -e '.deployment_branch_policy.custom_branch_policies == true
    and any(.protection_rules[]; .type == "required_reviewers")
    and .can_admins_bypass != true' <<<"$environment" >/dev/null ||
    die "The environment infra needs a list of deployment branches, a required reviewer and no administrator bypass"
  branches="$(gh api "$api/deployment-branch-policies")" || die "The branch rules of infra cannot be read"
  jq -e '[.branch_policies[] | [.name, (.type // "branch")]] == [["main", "branch"]]' <<<"$branches" >/dev/null ||
    die "The environment infra must allow the branch main and nothing else"
}
# GitHub masks a secret as a whole: this also masks the parts that a tool could print alone.
mask() {
  local name names
  hide() { if [[ -n $1 ]]; then echo "::add-mask::$1"; fi; }
  for name in "${SECRETS[@]}"; do
    [[ -n ${!name:-} ]] || die "The secret $name is missing"
    [[ ${!name} != *$'\n'* ]] || die "The secret $name must be one line"
    [[ $name == PRIVATE_REPOSITORY_NAMES ]] || hide "${!name}"
  done
  hide "$(cut -d: -f5 <<<"$ROLE_ARN")"
  names="$(jq -r 'if type == "object" then .[] else error("") end' <<<"$PRIVATE_REPOSITORY_NAMES" 2>/dev/null)" ||
    die "PRIVATE_REPOSITORY_NAMES must be a JSON object"
  while IFS= read -r name; do hide "$name"; done <<<"$names"
}
require_plan_id() {
  [[ $1 =~ ^plan-([0-9a-f]{40})-[1-9][0-9]{0,8}-[1-9][0-9]{0,2}$ ]] ||
    die "The plan must be plan-<40 character commit SHA>-<run number>-<attempt>"
  [[ ${BASH_REMATCH[1]} == "${GITHUB_SHA:?}" ]] || die "The plan is of another commit than main: run deploy again"
}
# The plan is of the newest deploy run, successful, of the head of main.
check_run() {
  local runs head run attempt
  require_plan_id "$1"
  IFS=- read -r _ _ run attempt <<<"$1"
  head="$(gh api "repos/${GITHUB_REPOSITORY:?}/commits/main" --jq .sha)" || die "The head of main cannot be read"
  [[ $head == "$GITHUB_SHA" ]] || die "main moved after this run started: run deploy again"
  runs="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/deploy.yml/runs?branch=main&per_page=50")" ||
    die "The runs of deploy cannot be read"
  # A run of a pull request, or of a fork, never counts.
  jq -e --argjson run "$run" --argjson attempt "$attempt" --arg sha "$GITHUB_SHA" --arg repo "$GITHUB_REPOSITORY" '
    [.workflow_runs[] | select((.event == "push" or .event == "workflow_dispatch")
      and .head_repository.full_name == $repo and .head_branch == "main")]
    | all(.run_number <= $run) and any(.run_number == $run and .run_attempt == $attempt and .head_sha == $sha
      and .conclusion == "success")' <<<"$runs" >/dev/null ||
    die "The plan is not of the newest successful deploy run: run deploy again"
}
# Shows the change set. Stops on a replacement and on the loss of data or audit logs; marks a change of their protection.
review() {
  local id type action replacement dynamic touched blocked=0 marked=0
  jq -e '(.Changes | type) == "array" and (.Changes | length) > 0' "$RUNNER_TEMP/set.json" >/dev/null 2>&1 ||
    die "The change set lists no changes: nothing is executed"
  # To a file: a failure of jq inside <(...) would be lost and the rows after it never read.
  # "dynamic": every reason to replace is a value of another resource, as in the permissions of a function.
  jq -r '.Changes[].ResourceChange | [.LogicalResourceId, .ResourceType, .Action, (.Replacement // "-"),
    ((.Details // []) | length > 0 and all(.[]; .Evaluation == "Dynamic" or .Target.RequiresRecreation == "Never")),
    ([.Details[]?.Target | .Name // .Attribute | select(IN("DeletionProtectionEnabled", "LifecycleConfiguration",
      "ResourcePolicy", "PolicyDocument", "DeletionPolicy", "UpdateReplacePolicy"))]
      | unique | join(" ") | if . == "" then "-" else . end)] | @tsv' \
    "$RUNNER_TEMP/set.json" >"$RUNNER_TEMP/rows.tsv" 2>/dev/null || die "Unreadable change set"
  say $'| Logical ID | Type | Action | Replacement | Attention |\n|---|---|---|---|---|'
  while IFS=$'\t' read -r id type action replacement dynamic touched; do
    local flag="" data=""
    [[ $id =~ ^[A-Za-z0-9]+$ && $type =~ ^[A-Za-z0-9:]+$ && $action =~ ^[A-Za-z]+$ &&
      $replacement =~ ^(True|False|Conditional|-)$ ]] || die "Unreadable change set"
    [[ ! $type =~ ^AWS::(DynamoDB::Table|S3::Bucket|S3::BucketPolicy)$ ]] || data=1
    [[ $action != Remove ]] || flag="deleted"
    [[ $replacement != Conditional ]] || flag="may be replaced"
    if [[ -n $data && $action == Modify && $touched != - ]]; then
      flag="**CHECK: $touched**" && marked=$((marked + 1))
    fi
    if [[ $replacement == True ]] ||
      [[ $replacement == Conditional && (-n $data || $dynamic != true) ]] ||
      [[ $action == Remove && (-n $data || $id =~ ^Ingest(Access)?LogGroup$) ]]; then
      flag="**BLOCKED**" && blocked=$((blocked + 1))
    fi
    say "| $id | $type | $action | $replacement | $flag |"
  done <"$RUNNER_TEMP/rows.tsv"
  ((marked == 0)) || say $'\n'"**CHECK before apply:** $marked changes touch deletion protection, lifecycle or policy."
  ((blocked == 0)) || die "$blocked blocked changes: nothing is executed. See 'Blocked changes' in docs/runbook.md"
}
stack_type() { # CREATE or UPDATE. Only the exact "does not exist" answer means a new stack.
  local state
  if ! state="$(cfn describe-stacks --query 'Stacks[0].StackStatus' --output text 2>"$RUNNER_TEMP/aws.log")"; then
    grep -qF "Stack with id $(config stack_name) does not exist" "$RUNNER_TEMP/aws.log" ||
      die "The state of the stack cannot be read"
    state=NONE
  fi
  case "$state" in
    NONE | REVIEW_IN_PROGRESS) echo CREATE ;;
    CREATE_COMPLETE | UPDATE_COMPLETE | UPDATE_ROLLBACK_COMPLETE | IMPORT_COMPLETE) echo UPDATE ;;
    *) die "The stack is in the state $state: see 'When a deployment fails' in docs/runbook.md" ;;
  esac
}
describe() { # describe <plan>: the full answer, to a file
  cfn describe-change-set --change-set-name "$1" --output json >"$RUNNER_TEMP/set.json" 2>"$RUNNER_TEMP/aws.log"
}
# Creates one change set, named as the plan. It never executes it.
plan() {
  local id="plan-${GITHUB_SHA:?}-${GITHUB_RUN_NUMBER:?}-${GITHUB_RUN_ATTEMPT:?}" bucket prefix type tags
  require_plan_id "$id"
  bucket="$(aws ssm get-parameter --name /addons/org/sam-artifacts/bucket-name --region "$REGION" \
    --query Parameter.Value --output text 2>"$RUNNER_TEMP/aws.log")" || die "The artifacts bucket cannot be read"
  echo "::add-mask::$bucket"
  prefix="$(config s3_prefix)"
  sam package --template-file templates/core.yaml --s3-bucket "$bucket" --s3-prefix "$prefix" --region "$REGION" \
    --output-template-file "$RUNNER_TEMP/packaged.yaml" --no-progressbar --force-upload >"$RUNNER_TEMP/aws.log" 2>&1 || report
  # The template is close to what a request takes: it goes through the bucket.
  aws s3 cp "$RUNNER_TEMP/packaged.yaml" "s3://$bucket/$prefix/$id.template" --sse AES256 --region "$REGION" \
    --only-show-errors >"$RUNNER_TEMP/aws.log" 2>&1 || report
  type="$(stack_type)" || exit 1
  # Every value is passed on every run. They travel in the environment and a file, never in the arguments.
  jq '[(to_entries[] | {ParameterKey: .key, ParameterValue: (.value | tostring)}),
    ({AlertEmail: $ENV.ALERT_EMAIL, SecOpsRoleSuffix: $ENV.SECOPS_ROLE_SUFFIX,
      BreakGlassRoleName: $ENV.BREAK_GLASS_ROLE_NAME, PrivateRepositoryNames: $ENV.PRIVATE_REPOSITORY_NAMES}
      | to_entries[] | {ParameterKey: .key, ParameterValue: .value})]' parameters/org.json >"$RUNNER_TEMP/values.json"
  tags="$(config tags | jq -R '[split(" ")[] | split("=") | {Key: .[0], Value: .[1]}]')"
  cfn create-change-set --change-set-name "$id" --change-set-type "$type" --tags "$tags" \
    --capabilities "$(config capabilities)" CAPABILITY_AUTO_EXPAND --parameters "file://$RUNNER_TEMP/values.json" \
    --template-url "https://$bucket.s3.$REGION.amazonaws.com/$prefix/$id.template" \
    >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
  # A change set without changes ends as FAILED, so the answer decides and not the waiter.
  cfn wait change-set-create-complete --change-set-name "$id" >/dev/null 2>&1 || true
  describe "$id" || report
  if jq -e '.Status == "FAILED" and ((.StatusReason // "") | test("didn.t contain changes|No updates are"))' \
    "$RUNNER_TEMP/set.json" >/dev/null; then
    say "Nothing to change: there is nothing to apply."
    return 0
  fi
  jq -e '.Status == "CREATE_COMPLETE" and .NextToken == null' "$RUNNER_TEMP/set.json" >/dev/null ||
    { cp "$RUNNER_TEMP/set.json" "$RUNNER_TEMP/aws.log" && report; }
  say "## Change set of $(config stack_name)"
  review
  say ""
  say "Nothing was executed. To apply it, run the workflow \`apply\` on \`main\` with: \`$id\`"
}
# Executes the change set that was reviewed: CloudFormation holds its template, parameters and package addresses.
apply() {
  local type waiter=stack-update-complete
  require_plan_id "$1"
  local ready='.Status == "CREATE_COMPLETE" and .ExecutionStatus == "AVAILABLE" and .NextToken == null'
  { describe "$1" && jq -e "$ready" "$RUNNER_TEMP/set.json" >/dev/null; } ||
    die "The change set is not available (executed, replaced or without changes): run deploy again"
  review
  type="$(stack_type)" || exit 1
  [[ $type == UPDATE ]] || waiter=stack-create-complete
  cfn execute-change-set --change-set-name "$1" >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
  cfn wait "$waiter" >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
  say "Stack deployed."
}
"$@"
