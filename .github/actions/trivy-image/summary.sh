#!/usr/bin/env bash
# trivy image summary and secret gate. Inputs via env: RESULTS_JSON (trivy
# image --format json), FAIL_ON (critical|high|medium|low|none). Writes
# per-label counts to GITHUB_OUTPUT and a table to GITHUB_STEP_SUMMARY.
# Findings a VEX document marked not_affected or fixed (trivy --vex
# --show-suppressed) are listed as notices and counted in
# vex-suppressed-count; trivy leaves them out of .Vulnerabilities, so they
# never reach the gate. A secret in the image always fails the step, whatever
# FAIL_ON is (docs/gate-policy.md: secrets are not configurable). Vulnerabilities are annotated and gated by the shared
# severity-gate (trivy-json), which runs after this script.
set -euo pipefail

case "${FAIL_ON}" in
  critical|high|medium|moderate|low|none) ;;
  *) echo "::error title=trivy::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac
# Fail closed on a missing, empty or non-trivy file rather than count zero.
jq -e 'has("SchemaVersion")' "${RESULTS_JSON}" > /dev/null 2>&1 \
  || { echo "::error title=trivy::results file is missing or not a trivy JSON report"; exit 1; }

count() { jq --arg s "$1" '[.Results[]?.Vulnerabilities[]? | select(.Severity == $s)] | length' "${RESULTS_JSON}"; }
CRIT=$(count CRITICAL); HIGH=$(count HIGH); MED=$(count MEDIUM); LOW=$(count LOW); UNK=$(count UNKNOWN)
SECRETS=$(jq '[.Results[]?.Secrets[]?] | length' "${RESULTS_JSON}")
VEX_FILTER='.Results[]?.ExperimentalModifiedFindings[]? | select(.Type == "vulnerability" and (.Status == "not_affected" or .Status == "fixed"))'
SUPPRESSED=$(jq "[${VEX_FILTER}] | length" "${RESULTS_JSON}")
TOTAL=$((CRIT+HIGH+MED+LOW+UNK))

# Package names, file paths and rule titles come from the scanned image:
# escape them as workflow-command data (%, CR, LF) so they cannot start a
# new command, and turn tabs into spaces so they cannot shift the fields.
# Titles stay fixed text, so no image text reaches a command property.
ESC='def esc: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A") | gsub("\t"; " ");'
jq -r "${ESC} ${VEX_FILTER}"' | [.Finding.Severity, .Finding.VulnerabilityID, .Finding.PkgName, .Finding.InstalledVersion, .Status] | map(esc) | join("\t")' "${RESULTS_JSON}" \
  | while IFS=$'\t' read -r sev id pkg inst status; do
      echo "::notice title=trivy VEX::${id}: ${pkg} ${inst} (${sev}) is ${status} per VEX; not gated"
    done
jq -r "${ESC}"' .Results[]? | .Target as $t | .Secrets[]? | [$t, .RuleID, .Title, (.StartLine // 0)] | map(esc) | join("\t")' "${RESULTS_JSON}" \
  | while IFS=$'\t' read -r target rule title line; do
      echo "::error title=trivy secret::${rule}: ${title} in ${target}:${line}"
    done

{
  echo "## Trivy image scan"
  echo
  echo "| Severity | Count |"
  echo "|---|---|"
  echo "| CRITICAL | ${CRIT} |"
  echo "| HIGH | ${HIGH} |"
  echo "| MEDIUM | ${MED} |"
  echo "| LOW | ${LOW} |"
  echo "| UNKNOWN | ${UNK} |"
  echo "| Secrets | ${SECRETS} |"
  echo "| Not affected per VEX | ${SUPPRESSED} |"
  echo
  echo "Counts use trivy's labels. The gate (\`fail-on-severity: ${FAIL_ON}\`) scores each finding by its highest CVSS base score; see the Enforce gate step."
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

{
  echo "critical-count=${CRIT}"
  echo "high-count=${HIGH}"
  echo "medium-count=${MED}"
  echo "low-count=${LOW}"
  echo "unknown-count=${UNK}"
  echo "secret-count=${SECRETS}"
  echo "vex-suppressed-count=${SUPPRESSED}"
} >> "${GITHUB_OUTPUT:-/dev/null}"
echo "trivy: ${TOTAL} vulnerabilit(y/ies) (critical ${CRIT}, high ${HIGH}, medium ${MED}, low ${LOW}, unknown ${UNK}), ${SECRETS} secret(s); threshold '${FAIL_ON}'"

# A secret in an image always blocks (docs/gate-policy.md).
if [ "${SECRETS}" -gt 0 ]; then
  echo "::error title=trivy::${SECRETS} secret(s) found in the image."
  exit 1
fi
