#!/usr/bin/env bash
# Table tests for the fail-on-severity mappings in the tflint and
# dependency-review composites (docs/gate-policy.md). Runs in CI in the
# severity-gate job, and locally with: bash tests/severity-mapping/run.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DR="${ROOT}/.github/actions/dependency-review/map-severity.sh"
TF="${ROOT}/.github/actions/tflint/map-severity.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

echo "== dependency-review: fail-on-severity -> upstream, vulnerability-check"
while read -r in want_up want_check; do
  : > "${TMP}/out"
  FAIL_ON="${in}" GITHUB_OUTPUT="${TMP}/out" bash "${DR}" > /dev/null
  got="$(grep '^upstream=' "${TMP}/out" | cut -d= -f2) $(grep '^vulnerability-check=' "${TMP}/out" | cut -d= -f2)"
  [ "${got}" = "${want_up} ${want_check}" ] || fail "dependency-review ${in}: got '${got}', want '${want_up} ${want_check}'"
done <<'CASES'
critical critical true
high high true
medium moderate true
moderate moderate true
low low true
none low false
CASES
if FAIL_ON=bogus GITHUB_OUTPUT="${TMP}/out" bash "${DR}" > "${TMP}/log" 2>&1; then fail "dependency-review bogus must fail"; fi
grep -q "invalid fail-on-severity 'bogus'" "${TMP}/log" || fail "dependency-review bogus named"

echo "== tflint: fail-on-severity (+ deprecated minimum-failure-severity) -> level, advisory"
while read -r in min want; do
  [ "${min}" = "-" ] && min=""
  FAIL_ON="${in}" MIN_SEVERITY="${min}" bash "${TF}" "${TMP}/tf" > "${TMP}/log"
  got="$(cat "${TMP}/tf")"
  [ "${got}" = "${want/,/ }" ] || fail "tflint ${in}/${min:-unset}: got '${got}', want '${want/,/ }'"
done <<'CASES'
critical - error,false
high - error,false
medium - warning,false
moderate - warning,false
low - notice,false
none - notice,true
none error error,false
bogus warning warning,false
CASES
FAIL_ON=none MIN_SEVERITY=error bash "${TF}" "${TMP}/tf" | grep -q "overrides fail-on-severity ('none'); using 'error'" || fail "tflint deprecation warning names both inputs"
if FAIL_ON=bogus MIN_SEVERITY="" bash "${TF}" "${TMP}/tf" > "${TMP}/log" 2>&1; then fail "tflint bogus must fail"; fi
grep -q "invalid fail-on-severity 'bogus'" "${TMP}/log" || fail "tflint bogus named"

echo "${fails} failure(s)"
exit "${fails}"
