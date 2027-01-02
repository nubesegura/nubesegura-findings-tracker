#!/usr/bin/env bash
# Change sets of the core, portal and edge stacks.
# Usage: bash scripts/changesets.sh <guard|mask|require_plan_id|check_run|plan|apply> [plan]
# The logs and the summary are public: the answers of AWS and SAM go to files that are never printed or uploaded. Only
# logical IDs, resource types, actions, states and kinds of error are shown.
set -euo pipefail
readonly REGION=us-east-2 STACKS=(core portal edge)
readonly SECRETS=(ROLE_ARN ALERT_EMAIL BREAK_GLASS_ROLE_NAME PRIVATE_REPOSITORY_NAMES)
# The portal and edge stacks are left out while none of these exists: the SAML application comes first.
readonly PORTAL_SECRETS=(SAML_METADATA_URL IDENTITY_STORE_ID SECOPS_GROUP_ID INSTANCE_KEY_ARN)
# The stack that config, cfn and report work on.
STACK=core
cd "$(dirname "${BASH_SOURCE[0]}")/.."
die() { echo "::error::$*" >&2 && exit 1; }
say() { echo "$*" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
config() { # config <key>: a deploy parameter of samconfig.toml
  python3 -I -c 'import sys, tomllib
print(tomllib.load(open("samconfig.toml", "rb"))[sys.argv[1]]["deploy"]["parameters"][sys.argv[2]])' "$STACK" "$1"
}
cfn() { aws cloudformation "$@" --stack-name "$(config stack_name)" --region "$(config region)"; }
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
    and .can_admins_bypass != true' <<<"$environment" >/dev/null ||
    die "The environment infra needs a list of deployment branches and no administrator bypass"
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
  for name in "${PORTAL_SECRETS[@]}"; do
    [[ ${!name:-} != *$'\n'* ]] || die "The secret $name must be one line"
    hide "${!name:-}"
  done
  # A tool could print the parts alone: the account of the management account, the key and the SAML application.
  name="${INSTANCE_KEY_ARN:-}" && hide "$(cut -d: -f5 <<<"$name")" && hide "${name##*/}"
  name="${SAML_METADATA_URL:-}" && hide "${name##*/}"
  # Empty while the hooks are off. It holds the account of the table of the hooks.
  name="${HOOKS_TABLE_KEY_ARN:-}"
  [[ $name != *$'\n'* ]] || die "The secret HOOKS_TABLE_KEY_ARN must be one line"
  hide "$name" && hide "$(cut -d: -f5 <<<"$name")" && hide "${name##*/}"
  hide "$(cut -d: -f5 <<<"$ROLE_ARN")"
  # Also the unique ID of the role and its first 12 characters, before the sign-in.
  [[ ${ROLE_ID:-} =~ ^AROA[A-Z0-9]{12,}$ ]] || die "The secret ROLE_ID is missing or is not a role unique ID (AROA...)"
  hide "$ROLE_ID" && hide "${ROLE_ID:0:12}"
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
  # apply takes the site from the artifact of that run.
  jq -r --argjson run "$run" 'first(.workflow_runs[] | select(.run_number == $run)) | "run-id=\(.id)"' <<<"$runs" \
    >>"${GITHUB_OUTPUT:-/dev/null}"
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
    ([.Details[]?.Target | .Name // .Attribute | select(IN("DeletionProtectionEnabled", "DeletionProtection", "LifecycleConfiguration",
      "ResourcePolicy", "PolicyDocument", "DeletionPolicy", "UpdateReplacePolicy"))]
      | unique | join(" ") | if . == "" then "-" else . end)] | @tsv' \
    "$RUNNER_TEMP/set.json" >"$RUNNER_TEMP/rows.tsv" 2>/dev/null || die "Unreadable change set"
  say $'| Logical ID | Type | Action | Replacement | Attention |\n|---|---|---|---|---|'
  while IFS=$'\t' read -r id type action replacement dynamic touched; do
    local flag="" data=""
    [[ $id =~ ^[A-Za-z0-9]+$ && $type =~ ^[A-Za-z0-9:]+$ && $action =~ ^[A-Za-z]+$ &&
      $replacement =~ ^(True|False|Conditional|-)$ ]] || die "Unreadable change set"
    [[ ! $type =~ ^AWS::(DynamoDB::Table|S3::Bucket|S3::BucketPolicy|Cognito::UserPool)$ ]] || data=1
    # The SAML application and DNS name these by identifier: they are never replaced or removed.
    local named=$data
    [[ ! $type =~ ^AWS::(CloudFront::Distribution|Cognito::UserPoolClient|ApiGatewayV2::Api|ApiGatewayV2::DomainName)$ ]] || named=1
    [[ $action != Remove ]] || flag="deleted"
    [[ $replacement != Conditional ]] || flag="may be replaced"
    if [[ -n $data && $action == Modify && $touched != - ]]; then
      flag="**CHECK: $touched**" && marked=$((marked + 1))
    fi
    if [[ $replacement == True ]] ||
      [[ $replacement == Conditional && (-n $named || $dynamic != true) ]] ||
      [[ $action == Remove && (-n $named || $id =~ ^(Ingest|IngestAccess|PortalAccess|State|Findings|Report|Exceptions|Pipeline|Sechub)LogGroup$) ]]; then
      flag="**BLOCKED**" && blocked=$((blocked + 1))
    fi
    say "| $id | $type | $action | $replacement | $flag |"
  done <"$RUNNER_TEMP/rows.tsv"
  ((marked == 0)) || say $'\n'"**CHECK before apply:** $marked changes touch deletion protection, lifecycle or policy."
  ((blocked == 0)) || die "$blocked blocked changes: nothing is executed. See 'Blocked changes' in docs/runbook.md"
}
stack_state() { # NONE only for the exact "does not exist" answer.
  local state
  if state="$(cfn describe-stacks --query 'Stacks[0].StackStatus' --output text 2>"$RUNNER_TEMP/aws.log")"; then
    echo "$state"
  elif grep -qF "Stack with id $(config stack_name) does not exist" "$RUNNER_TEMP/aws.log"; then
    echo NONE
  else
    die "The state of the $STACK stack cannot be read"
  fi
}
stack_type() { # CREATE or UPDATE
  local state
  state="$(stack_state)" || exit 1
  case "$state" in
    NONE | REVIEW_IN_PROGRESS) echo CREATE ;;
    CREATE_COMPLETE | UPDATE_COMPLETE | UPDATE_ROLLBACK_COMPLETE | IMPORT_COMPLETE) echo UPDATE ;;
    *) die "The $STACK stack is in the state $state: see 'When a deployment fails' in docs/runbook.md" ;;
  esac
}
output_of() { # output_of <key>: one output of the stack
  cfn describe-stacks --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text 2>"$RUNNER_TEMP/aws.log"
}
describe() { # describe <plan>: the full answer, to a file
  cfn describe-change-set --change-set-name "$1" --output json >"$RUNNER_TEMP/set.json" 2>"$RUNNER_TEMP/aws.log"
}
no_changes() {
  jq -e '.Status == "FAILED" and ((.StatusReason // "") | test("didn.t contain changes|No updates are"))' \
    "$RUNNER_TEMP/set.json" >/dev/null
}
# The values of the parameters that the template declares: the public ones from parameters/org.json, the private ones
# from the environment. They travel in the environment and a file, never in the arguments. A missing one stops.
parameters() {
  local declared
  declared="$(awk '/^[A-Za-z]/ {inside = /^Parameters:/} inside && /^  [A-Za-z0-9]+:/ {sub(":.*", ""); print $1}' \
    "templates/$STACK.yaml" | jq -R . | jq -s .)"
  jq --argjson declared "$declared" '
    (. + ({AlertEmail: $ENV.ALERT_EMAIL, BreakGlassRoleName: $ENV.BREAK_GLASS_ROLE_NAME, PrivateRepositoryNames: $ENV.PRIVATE_REPOSITORY_NAMES,
        SamlMetadataUrl: $ENV.SAML_METADATA_URL, IdentityStoreId: $ENV.IDENTITY_STORE_ID,
        SecOpsGroupId: $ENV.SECOPS_GROUP_ID, InstanceKeyArn: $ENV.INSTANCE_KEY_ARN,
        DistributionId: $ENV.DISTRIBUTION_ID} | with_entries(select((.value // "") != "")))
      # Always passed, empty too: the stack never keeps an earlier one. A rule rejects an empty certificate
      # outside prepare, and an empty key unless HooksExceptions is off.
      + {SiteCertificateArn: ($ENV.SITE_CERTIFICATE_ARN // ""),
        HooksTableKeyArn: ($ENV.HOOKS_TABLE_KEY_ARN // "")}) as $values
    | [$declared[] as $key | {ParameterKey: $key, ParameterValue: ($values[$key] // error($key)
        | if type == "array" then join(",") else tostring end)}]' parameters/org.json
}
# Creates the change set of one stack. It never executes it.
create() { # create <plan> <template argument>...
  local id=$1 type tags
  shift
  type="$(stack_type)" || exit 1
  parameters >"$RUNNER_TEMP/values.json" || die "A value of a parameter of the $STACK stack is missing"
  tags="$(config tags | jq -R '[split(" ")[] | split("=") | {Key: .[0], Value: .[1]}]')"
  cfn create-change-set --change-set-name "$id" --change-set-type "$type" --tags "$tags" \
    --parameters "file://$RUNNER_TEMP/values.json" "$@" >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
  # A change set without changes ends as FAILED, so the answer decides and not the waiter.
  cfn wait change-set-create-complete --change-set-name "$id" >/dev/null 2>&1 || true
  describe "$id" || report
  say "## Change set of $(config stack_name)"
  if no_changes; then
    say "Nothing to change."
    return 0
  fi
  jq -e '.Status == "CREATE_COMPLETE" and .NextToken == null' "$RUNNER_TEMP/set.json" >/dev/null ||
    { cp "$RUNNER_TEMP/set.json" "$RUNNER_TEMP/aws.log" && report; }
  review
}
# Packages a SAM template and creates its change set. The template is close to what a request takes: it goes through
# the bucket.
create_packaged() { # create_packaged <plan> <bucket>
  local id=$1 bucket=$2 prefix
  prefix="$(config s3_prefix)"
  sam package --template-file "templates/$STACK.yaml" --s3-bucket "$bucket" --s3-prefix "$prefix" --region "$REGION" \
    --output-template-file "$RUNNER_TEMP/$STACK.yaml" --no-progressbar --force-upload >"$RUNNER_TEMP/aws.log" 2>&1 ||
    report
  aws s3 cp "$RUNNER_TEMP/$STACK.yaml" "s3://$bucket/$prefix/$id.template" --sse AES256 --region "$REGION" \
    --only-show-errors >"$RUNNER_TEMP/aws.log" 2>&1 || report
  create "$id" --capabilities "$(config capabilities)" CAPABILITY_AUTO_EXPAND \
    --template-url "https://$bucket.s3.$REGION.amazonaws.com/$prefix/$id.template"
}
# true or false; some secrets of the portal without the others is a mistake, never a reason to leave it out.
portal_configured() {
  local name set=0
  for name in "${PORTAL_SECRETS[@]}"; do
    [[ -z ${!name:-} ]] || set=$((set + 1))
  done
  ((set == 0 || set == ${#PORTAL_SECRETS[@]})) || die "Set all of these secrets or none: ${PORTAL_SECRETS[*]}"
  if ((set > 0)); then echo true; else echo false; fi
}
# The stages of the site move one step at a time: prepare, both, own, and back. No portal stack, or one deployed without
# SiteStage, is before prepare. A failed read stops.
site_step() { # site_step <next stage>
  local state answer="[]" deployed
  state="$(stack_state)" || exit 1
  if [[ $state != NONE && $state != REVIEW_IN_PROGRESS ]]; then
    answer="$(cfn describe-stacks --query 'Stacks[0].Parameters' --output json 2>"$RUNNER_TEMP/aws.log")" ||
      die "The stage of the portal stack cannot be read"
  fi
  deployed="$(jq -r '(. // [])[] | select(.ParameterKey == "SiteStage") | .ParameterValue' <<<"$answer" 2>/dev/null)" ||
    die "The stage of the portal stack cannot be read"
  case "${deployed:-none}:$1" in
    none:prepare | prepare:prepare | prepare:both | both:prepare | both:both | both:own | own:both | own:own) ;;
    *) die "SiteStage cannot skip a step: see 'Own address' in docs/runbook.md" ;;
  esac
}
# The certificate of the site, output of the edge stack, for the portal stack. prepare uses none and gets an empty value,
# so that the parameter never changes without a resource. After it, a failed read or no certificate stops.
site_certificate() { # site_certificate <next stage>
  local state outputs STACK=edge
  export SITE_CERTIFICATE_ARN=""
  [[ $1 != prepare ]] || return 0
  state="$(stack_state)" || exit 1
  if [[ $state != NONE && $state != REVIEW_IN_PROGRESS ]]; then
    outputs="$(cfn describe-stacks --query 'Stacks[0].Outputs' --output json 2>"$RUNNER_TEMP/aws.log")" ||
      die "The certificate of the site cannot be read"
    SITE_CERTIFICATE_ARN="$(jq -r '(. // [])[] | select(.OutputKey == "SiteCertificateArn") | .OutputValue' \
      <<<"$outputs" 2>/dev/null)" || die "The certificate of the site cannot be read"
  fi
  [[ -n $SITE_CERTIFICATE_ARN ]] || die "The edge stack gives no certificate of the site: SiteStage must be prepare"
  echo "::add-mask::$SITE_CERTIFICATE_ARN"
  echo "::add-mask::${SITE_CERTIFICATE_ARN##*/}"
}
# Creates the change sets, all named as the plan.
plan() {
  local id="plan-${GITHUB_SHA:?}-${GITHUB_RUN_NUMBER:?}-${GITHUB_RUN_ATTEMPT:?}" bucket portal state stage
  require_plan_id "$id"
  portal="$(portal_configured)" || exit 1
  bucket="$(aws ssm get-parameter --name /addons/org/sam-artifacts/bucket-name --region "$REGION" \
    --query Parameter.Value --output text 2>"$RUNNER_TEMP/aws.log")" || die "The artifacts bucket cannot be read"
  echo "::add-mask::$bucket"
  create_packaged "$id" "$bucket"

  STACK=portal
  state="$(stack_state)" || exit 1
  if [[ $portal == false ]]; then
    [[ $state == NONE ]] || die "The portal stack exists and its secrets are missing: see docs/runbook.md"
    say "Portal and edge stacks: left out, the secrets of the portal are not set."
  else
    stage="$(jq -er .SiteStage parameters/org.json)" || die "SiteStage is missing in parameters/org.json"
    site_step "$stage"
    site_certificate "$stage"
    create_packaged "$id" "$bucket"
    # The edge stack needs the distribution: it is planned once apply has created the portal stack.
    if [[ $state == NONE || $state == REVIEW_IN_PROGRESS ]]; then
      say "Edge stack: planned by the next deploy run, after apply creates the portal stack."
    else
      DISTRIBUTION_ID="$(output_of DistributionId)" || report
      export DISTRIBUTION_ID
      STACK=edge
      create "$id" --template-body file://templates/edge.yaml
    fi
  fi
  say ""
  say "Nothing was executed. To apply it, run the workflow \`apply\` on \`main\` with: \`$id\`"
}
site_enabled() { # a read that fails stops: it never counts as enabled
  local distribution enabled
  distribution="$(output_of DistributionId)" || report
  enabled="$(aws cloudfront get-distribution-config --id "$distribution" --query DistributionConfig.Enabled \
    --output text 2>"$RUNNER_TEMP/aws.log")" || die "The distribution of the site cannot be read"
  [[ $enabled == True ]]
}
# The function `cutoff` disables the site, and an update of the distribution would enable it again without notice.
require_enabled() {
  local state
  state="$(stack_state)" || exit 1
  [[ $state == REVIEW_IN_PROGRESS ]] || site_enabled ||
    die "The site is disabled: the portal stack is not executed. See 'The site was cut' in docs/runbook.md"
}
# Executes the change sets that were reviewed: CloudFormation holds their templates, parameters and package addresses.
# All of them are read before the first one is executed.
apply() {
  local state type waiter pending=()
  require_plan_id "$1"
  local ready='.Status == "CREATE_COMPLETE" and .ExecutionStatus == "AVAILABLE" and .NextToken == null'
  for STACK in "${STACKS[@]}"; do
    state="$(stack_state)" || exit 1
    # Only a stack that was left out of the plan can be missing: core never is.
    [[ $state != NONE || $STACK == core ]] || continue
    describe "$1" || die "The change set of the $STACK stack is not available (executed or replaced): run deploy again"
    ! no_changes || continue
    jq -e "$ready" "$RUNNER_TEMP/set.json" >/dev/null ||
      die "The change set of the $STACK stack is not available (executed or replaced): run deploy again"
    say "## Change set of $(config stack_name)"
    review
    pending+=("$STACK")
  done
  for STACK in "${pending[@]}"; do
    type="$(stack_type)" || exit 1
    waiter=stack-update-complete
    [[ $type == UPDATE ]] || waiter=stack-create-complete
    [[ $STACK != portal ]] || require_enabled
    cfn execute-change-set --change-set-name "$1" >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
    cfn wait "$waiter" >/dev/null 2>"$RUNNER_TEMP/aws.log" || report
    say "Stack deployed: $(config stack_name)"
  done
  # For the publication of the site, while there is a portal stack.
  STACK=portal
  state="$(stack_state)" || exit 1
  rm -f "$RUNNER_TEMP/outputs.json"
  [[ $state != NONE && $state != REVIEW_IN_PROGRESS ]] || return 0
  # Without the outputs the workflow neither publishes nor tests a site that was cut.
  if ! site_enabled; then
    say "The site is disabled: it is not published and not tested. See 'The site was cut' in docs/runbook.md"
    return 0
  fi
  cfn describe-stacks --query 'Stacks[0].Outputs' --output json >"$RUNNER_TEMP/outputs.json" \
    2>"$RUNNER_TEMP/aws.log" || report
}
"$@"
