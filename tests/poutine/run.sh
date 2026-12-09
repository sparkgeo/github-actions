#!/usr/bin/env bash
# Pipeline posture (issue #234): poutine on the fixture repository must report
# the PR-title injection and the pull_request_target checkout of the PR head;
# summary.sh must accept the SARIF and apply fail-on-severity by level
# (error = high, warning = medium, note = low).
# Usage: tests/poutine/run.sh <poutine binary>
set -euo pipefail
POUTINE="${1:?usage: run.sh <poutine binary>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUMMARY="${HERE}/../../.github/actions/pipeline-posture/summary.sh"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }

( cd "${HERE}/fixtures/repo" && "${POUTINE}" analyze_local . --format sarif --quiet --disable-version-check ) > "${WORK}/out.sarif"
check "both flaws reported" \
  "$(jq -r '[.runs[].results[] | "\(.ruleId):\(.level):\(.locations[0].physicalLocation.artifactLocation.uri)"] | sort | join(" ")' "${WORK}/out.sarif")" \
  "injection:warning:.github/workflows/vulnerable.yml untrusted_checkout_exec:error:.github/workflows/vulnerable.yml"
check "each finding has a line" "$(jq '[.runs[].results[] | select(.locations[0].physicalLocation.region.startLine > 0)] | length' "${WORK}/out.sarif")" "2"

export GITHUB_STEP_SUMMARY="${WORK}/summary.md"
status=0; bash "${SUMMARY}" "${WORK}/out.sarif" none > "${WORK}/counts" || status=$?
check "fail-on-severity none reports only" "$(tr '\n' ' ' < "${WORK}/counts")${status}" "error-count=1 warning-count=1 note-count=0 blocking-count=0 0"
check "summary names the zizmor audit" "$(grep -c 'template-injection' "${WORK}/summary.md")" "1"
status=0; bash "${SUMMARY}" "${WORK}/out.sarif" high > "${WORK}/counts" || status=$?
check "fail-on-severity high counts only errors" "$(grep blocking "${WORK}/counts")/${status}" "blocking-count=1/1"
status=0; bash "${SUMMARY}" "${WORK}/out.sarif" medium > "${WORK}/counts" || status=$?
check "fail-on-severity medium counts errors and warnings" "$(grep blocking "${WORK}/counts")/${status}" "blocking-count=2/1"
echo '{"version": "2.0.0"}' > "${WORK}/bad.sarif"
status=0; bash "${SUMMARY}" "${WORK}/bad.sarif" none > /dev/null 2>&1 || status=$?
check "non-SARIF input is rejected" "${status}" "1"
status=0; bash "${SUMMARY}" "${WORK}/out.sarif" critical > "${WORK}/counts" || status=$?
check "fail-on-severity critical fails on errors like high" "$(grep blocking "${WORK}/counts")/${status}" "blocking-count=1/1"
# Hand-written SARIF: one finding per level, a clean run, and a run with no results key.
jq -n '{version: "2.1.0", runs: [{results: [{ruleId: "a", level: "error"}, {ruleId: "b", level: "warning"}, {ruleId: "c", level: "note"}]}]}' > "${WORK}/levels.sarif"
status=0; bash "${SUMMARY}" "${WORK}/levels.sarif" low > "${WORK}/counts" || status=$?
check "fail-on-severity low counts every level" "$(grep blocking "${WORK}/counts")/${status}" "blocking-count=3/1"
status=0; bash "${SUMMARY}" "${WORK}/levels.sarif" medium > "${WORK}/counts" || status=$?
check "fail-on-severity medium leaves notes out" "$(grep blocking "${WORK}/counts")/${status}" "blocking-count=2/1"
echo '{"version": "2.1.0", "runs": [{"results": []}, {}]}' > "${WORK}/clean.sarif"
status=0; bash "${SUMMARY}" "${WORK}/clean.sarif" low > "${WORK}/counts" || status=$?
check "a clean run and a run without results pass" "$(tr '\n' ' ' < "${WORK}/counts")${status}" "error-count=0 warning-count=0 note-count=0 blocking-count=0 0"
GITHUB_STEP_SUMMARY="${WORK}/heading.md" bash "${SUMMARY}" "${WORK}/clean.sarif" none low > /dev/null
check "the heading names the gate, not the report-only call" "$(grep -c '^### .*fail-on-severity: low)' "${WORK}/heading.md")" "1"
check "two runs get a per-repository table" "$(grep -c 'repositories analysed' "${WORK}/heading.md")" "1"
status=0; bash "${SUMMARY}" "${WORK}/out.sarif" error > /dev/null 2>&1 || status=$?
check "a tool-native level is rejected" "${status}" "1"

exit "${fail}"
