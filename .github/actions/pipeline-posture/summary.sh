#!/usr/bin/env bash
# Summarise a poutine SARIF file and apply fail-on-severity (issue #234).
# Usage: summary.sh <poutine.sarif> <fail-on-severity: critical|high|medium|low|none> [heading severity]
# The optional third argument only names the gate in the summary heading.
# poutine levels map as in docs/gate-policy.md: error = high, warning = medium,
# note = low; levels top out at error, so critical fails on errors like high.
# Prints error-count, warning-count, note-count and blocking-count for
# GITHUB_OUTPUT; appends a per-rule table to GITHUB_STEP_SUMMARY (stderr when
# unset). Exits 1 when a finding is at or above fail-on.
set -euo pipefail
SARIF="$1"
SEVERITY="$2"
case "${SEVERITY}" in
  critical|high) FAIL_ON=error ;;
  medium) FAIL_ON=warning ;;
  low) FAIL_ON=note ;;
  none) FAIL_ON=none ;;
  *) echo "::error title=pipeline-posture::fail-on-severity must be critical, high, medium, low or none" >&2; exit 1 ;;
esac
jq -e '.version == "2.1.0" and (.runs | type == "array")' "${SARIF}" > /dev/null \
  || { echo "::error title=pipeline-posture::${SARIF} is not SARIF 2.1.0" >&2; exit 1; }

# poutine rule -> zizmor audit that covers the same flaw in the PR gate (#25),
# so a weekly finding already blocked at PR time is not ticketed twice.
ZIZMOR='{"injection":"template-injection","untrusted_checkout_exec":"dangerous-triggers","default_permissions_on_risky_events":"excessive-permissions","if_always_true":"unsound-condition","job_all_secrets":"overprovisioned-secrets","known_vulnerability_in_build_component":"known-vulnerable-actions","pr_runs_on_self_hosted":"self-hosted-runner","confused_deputy_auto_merge":"bot-conditions","unpinnable_action":"unpinned-uses"}'
summary="$(jq -r --argjson z "${ZIZMOR}" '
  [.runs[].results[]? | {rule: .ruleId, level: (.level // "warning")}]
  | group_by(.rule)
  | (["| poutine rule | Findings | Highest level | Also caught by zizmor |", "|---|---|---|---|"]
     + map("| `\(.[0].rule)` | \(length) | \(map(.level) | if index("error") then "error" elif index("warning") then "warning" else "note" end) | \($z[.[0].rule] // "-") |"))
  | join("\n")' "${SARIF}")"
{
  echo "### Pipeline posture (poutine, fail-on-severity: ${3:-${SEVERITY}})"
  echo
  echo "${summary}"
  # Scope org: one run per repository, named by its versionControlProvenance.
  if [ "$(jq '.runs | length' "${SARIF}")" -gt 1 ]; then
    echo
    echo "$(jq '.runs | length' "${SARIF}") repositories analysed."
    echo
    echo "| Repository | error | warning | note |"
    echo "|---|---|---|---|"
    jq -r '.runs[] | [.results[]? | .level // "warning"] as $l
      | "| \(.versionControlProvenance[0].repositoryUri // "?") | \($l | map(select(. == "error")) | length) | \($l | map(select(. == "warning")) | length) | \($l | map(select(. == "note")) | length) |"' "${SARIF}"
  fi
} >> "${GITHUB_STEP_SUMMARY:-/dev/stderr}"

blocking=0
for level in error warning note; do
  n="$(jq --arg l "${level}" '[.runs[].results[]? | select((.level // "warning") == $l)] | length' "${SARIF}")"
  echo "${level}-count=${n}"
  # Levels are ordered error > warning > note; count everything at or above fail-on.
  if [ "${FAIL_ON}" != "none" ]; then blocking=$((blocking + n)); fi
  if [ "${level}" = "${FAIL_ON}" ]; then FAIL_ON=none; fi
done
echo "blocking-count=${blocking}"
[ "${blocking}" = "0" ]
