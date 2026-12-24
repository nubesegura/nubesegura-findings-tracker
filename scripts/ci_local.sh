#!/usr/bin/env bash
# The checks of the CI. Usage: bash scripts/ci_local.sh [job]; without a job, all of them.
# Jobs: lint types imports test frontend iac workflows. A job whose subject does not exist yet checks nothing and says
# so. "setup" installs the locked tools (into .venv; on a CI runner, into its Python), "versions" prints the toolchain
# versions and "subjects" prints which of those subjects exist, so that the workflows show the others as skipped.
set -euo pipefail
shopt -s nullglob

readonly PYTHON_VERSION="3.14"
readonly FLUTTER_VERSION="3.50.1"
readonly JOBS=(lint types imports test frontend iac workflows)
readonly PACKAGE_DIR="src/backend/findings_tracker"
readonly FRONTEND_DIR="src/frontend"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ -d .venv/bin ]]; then
  PATH="$PWD/.venv/bin:$PATH"
fi
export SAM_CLI_TELEMETRY=0
not_checked=()

nothing_to_check() {
  echo "NOTHING CHECKED: $1 does not exist yet"
  not_checked+=("${FUNCNAME[1]#job_}")
}

has_package() {
  [[ -d $PACKAGE_DIR ]]
}

has_frontend() {
  [[ -f $FRONTEND_DIR/pubspec.yaml ]]
}

has_templates() {
  local templates=(templates/*.yaml)
  ((${#templates[@]} > 0))
}

job_setup() {
  if [[ ! -d .venv/bin && -z ${CI:-} ]]; then
    echo "error: create the virtual environment first: python$PYTHON_VERSION -m venv .venv" >&2
    return 1
  fi
  # The options of the lock keep every package a wheel, except the one that publishes none.
  python -m pip install --require-hashes -r requirements-dev.txt
}

job_versions() {
  echo "python-version=$PYTHON_VERSION"
  echo "flutter-version=$FLUTTER_VERSION"
}

job_subjects() {
  local name
  for name in package frontend templates; do
    if "has_$name"; then
      echo "$name=true"
    else
      echo "$name=false"
    fi
  done
}

job_lint() {
  ruff check .
  ruff format --check .
}

job_types() {
  # mypy stops on a folder without Python files: until the package exists, only the tests are checked.
  if has_package; then
    mypy
  else
    mypy tests
  fi
}

job_imports() {
  if ! has_package; then
    nothing_to_check "$PACKAGE_DIR"
    return
  fi
  PYTHONPATH=src/backend lint-imports
}

job_test() {
  local coverage=()
  # Without the package there is no code to measure; the tests of the repository itself still run.
  if has_package; then
    coverage=(--cov --cov-report=term)
  fi
  timeout 600 python -m pytest -q "${coverage[@]}"
}

job_frontend() {
  if ! has_frontend; then
    nothing_to_check "$FRONTEND_DIR/pubspec.yaml"
    return
  fi
  if [[ $(flutter --version 2>/dev/null) != "Flutter $FLUTTER_VERSION "* ]]; then
    echo "error: Flutter $FLUTTER_VERSION is required" >&2
    return 1
  fi
  (
    cd "$FRONTEND_DIR"
    flutter pub get --enforce-lockfile
    flutter analyze
    dart format --output=none --set-exit-if-changed .
    timeout 900 flutter test --coverage
    # At least 85 % of the logic of the site (constitution 6).
    awk -F: '/^SF:/{logic = $2 ~ /^lib\/(api|session)\//} logic && /^LF:/{all += $2} logic && /^LH:/{hit += $2}
      END {share = all ? 100 * hit / all : 0; printf "logic coverage: %.1f %%\n", share; exit share < 85}' coverage/lcov.info
    flutter build web --release --no-web-resources-cdn
  )
}

job_iac() {
  local template region
  if ! has_templates; then
    nothing_to_check "templates/*.yaml"
    return
  fi
  for template in templates/*.yaml; do
    region="us-east-2"
    if [[ $template == templates/edge.yaml || $template == templates/cert.yaml ]]; then
      region="us-east-1"
    fi
    cfn-lint --regions "$region" --template "$template"
    sam validate --lint --region "$region" --template-file "$template"
  done
}

job_workflows() {
  actionlint
  shellcheck scripts/*.sh
}

if (($# > 1)); then
  echo "usage: $0 [job]" >&2
  exit 2
fi
if (($# == 1)); then
  if [[ " ${JOBS[*]} setup versions subjects " != *" $1 "* ]]; then
    echo "error: unknown job '$1' (jobs: ${JOBS[*]})" >&2
    exit 2
  fi
  "job_$1"
else
  for job in "${JOBS[@]}"; do
    echo "== $job"
    "job_$job"
  done
  if ((${#not_checked[@]} > 0)); then
    echo "== NOTHING CHECKED in: ${not_checked[*]} (not a pass: there is nothing to check yet)"
  fi
fi
