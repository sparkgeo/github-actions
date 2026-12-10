#!/usr/bin/env bash
# semgrep gate. Inputs via env: RESULTS_JSON (semgrep --json-output),
# FAIL_ON (critical|high|medium|low|none; moderate = medium). Writes
# per-severity counts and max-severity to GITHUB_OUTPUT, a summary to
# GITHUB_STEP_SUMMARY, and one inline annotation per finding.
#
# Mapping per docs/gate-policy.md. semgrep rules use either the legacy
# levels or the newer ones:
#   CRITICAL               -> critical
#   ERROR, HIGH            -> high
#   WARNING, MEDIUM        -> medium
#   INFO, LOW              -> low
#   INVENTORY, EXPERIMENT  -> not a finding (ignored)
# With USE_SECURITY_SEVERITY=true (engine: opengrep), a finding whose rule
# sets metadata.security-severity (Critical, High, Medium, Low, Info; GitLab
# sast-rules do, #314) takes the higher of the two: those rules keep the real
# rating there and a lower legacy level. The semgrep path keeps its ranking.
# A finding blocks when its rank is at or above FAIL_ON; `none` never blocks.
set -euo pipefail

case "${FAIL_ON}" in
  critical) T=4 ;;
  high) T=3 ;;
  medium|moderate) T=2 ;;
  low) T=1 ;;
  none) T=99 ;;
  *) echo "::error title=semgrep::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac

# Fail closed on a missing, empty or non-semgrep file rather than count zero.
jq -e 'has("results") and (.results | type == "array")' "${RESULTS_JSON}" > /dev/null 2>&1 \
  || { echo "::error title=semgrep::results file is missing or not semgrep JSON output"; exit 1; }

# Escape workflow-command data and properties (%, CR, LF; ',' and ':' too in
# properties) so text from the scanned repo cannot end or forge a command.
USE_SS=false; [ "${USE_SECURITY_SEVERITY:-false}" = true ] && USE_SS=true
# shellcheck disable=SC2016  # jq program: $r, $t and $use are jq variables
JQ_DEFS='
def rank: {"CRITICAL":4,"ERROR":3,"HIGH":3,"WARNING":2,"MEDIUM":2,"INFO":1,"LOW":1}[.] // 0;
def srank: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":1}[.] // 0;
def esc: gsub("%";"%25") | gsub("\r";"%0D") | gsub("\n";"%0A");
def prop: esc | gsub(":";"%3A") | gsub(",";"%2C");
[.results[] | .extra.severity |= ascii_upcase | select(.extra.severity | rank > 0)
  | (if $use then (.extra.metadata["security-severity"] // "") | tostring | ascii_upcase | srank else 0 end) as $s
  | if $s > (.extra.severity | rank) then .extra.severity = (["", "LOW", "MEDIUM", "HIGH", "CRITICAL"][$s]) else . end] as $r'

read -r CRIT HIGH MED LOW MAXR BLOCKED < <(jq -r --argjson t "${T}" --argjson use "${USE_SS}" "${JQ_DEFS}"'
  | [($r | map(select(.extra.severity | rank == 4)) | length),
     ($r | map(select(.extra.severity | rank == 3)) | length),
     ($r | map(select(.extra.severity | rank == 2)) | length),
     ($r | map(select(.extra.severity | rank == 1)) | length),
     ([$r[].extra.severity | rank] | max // 0),
     ($r | map(select(.extra.severity | rank >= $t)) | length)] | @tsv' "${RESULTS_JSON}")
PARSE_ERRORS=$(jq '[.errors[]?] | length' "${RESULTS_JSON}")
SCANNED=$(jq '[.paths.scanned[]?] | length' "${RESULTS_JSON}")
MAX=$(echo "none low medium high critical" | cut -d' ' -f$((MAXR + 1)))
TOTAL=$((CRIT + HIGH + MED + LOW))

jq -r --argjson use "${USE_SS}" "${JQ_DEFS}"'
  | $r[]
  | (if (.extra.severity | rank) >= 3 then "error" elif (.extra.severity | rank) == 2 then "warning" else "notice" end) as $kind
  | "::\($kind) file=\(.path | prop),line=\(.start.line),title=\("semgrep " + (.check_id | split(".") | last) | prop)::\(.extra.message | .[0:300] | esc)"' \
  "${RESULTS_JSON}"

{
  echo "## Semgrep"
  echo
  echo "| Severity | Count |"
  echo "|---|---|"
  echo "| CRITICAL (critical) | ${CRIT} |"
  echo "| ERROR, HIGH (high) | ${HIGH} |"
  echo "| WARNING, MEDIUM (medium) | ${MED} |"
  echo "| INFO, LOW (low) | ${LOW} |"
  echo
  echo "Files scanned: ${SCANNED}; parse errors: ${PARSE_ERRORS}. Gate: \`fail-on-severity: ${FAIL_ON}\`; highest found: \`${MAX}\`."
  if [ "${TOTAL}" -gt 10 ]; then
    echo
    echo "GitHub shows only the first 10 annotations of each kind per step: see the step log or the Security tab for all ${TOTAL}."
  fi
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

{
  echo "critical-count=${CRIT}"
  echo "error-count=$((CRIT + HIGH))"
  echo "warning-count=${MED}"
  echo "info-count=${LOW}"
  echo "max-severity=${MAX}"
} >> "${GITHUB_OUTPUT:-/dev/null}"
echo "semgrep: ${CRIT} critical, ${HIGH} high, ${MED} medium, ${LOW} low finding(s) across ${SCANNED} file(s); threshold '${FAIL_ON}'"

# Nothing scanned (every file ignored or excluded) is a skipped gate, not a pass.
if [ "${SCANNED}" -eq 0 ] && [ "${FAIL_ON}" != "none" ]; then
  echo "::error title=semgrep::no files were scanned; check directory, exclude and .semgrepignore"
  exit 1
fi
if [ "${PARSE_ERRORS}" -gt 0 ]; then
  echo "::warning title=semgrep::semgrep reported ${PARSE_ERRORS} error(s) (parse errors, timeouts or rule errors): some files may not have been fully scanned"
fi
if [ "${BLOCKED}" -gt 0 ]; then
  echo "::error title=semgrep::${BLOCKED} finding(s) at or above '${FAIL_ON}' severity."
  exit 1
fi
