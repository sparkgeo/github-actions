#!/usr/bin/env bash
# k8s-scan gate for Kubernetes misconfigurations and secrets. Image CVEs are
# gated separately by the shared severity-gate (CVSS, docs/gate-policy.md).
#
# Inputs via env:
#   RESULTS_DIR  trivy JSON files: charts.json (`trivy fs` on charts-dir) and
#                kustomize-<n>.json (`trivy fs` on each rendered overlay)
#   FAIL_ON      critical|high|medium|low|none (moderate = medium)
#   SCAN_ERRORS  number of render or scan steps that failed (default 0)
#   IMAGE_MAX    max-severity from the image gate, folded into max-severity
#
# Misconfigurations carry only trivy's label, so labels map 1:1: critical ->
# CRITICAL; high -> HIGH+; medium -> MEDIUM+; low -> LOW, UNKNOWN and above.
# Fails closed: a failed render or scan, or a result file that is not trivy
# JSON, always fails; no result files fails unless the gate is none; a secret
# fails unless the gate is none.
#
# Writes misconfiguration counts, secret-count and max-severity to
# GITHUB_OUTPUT, a table to GITHUB_STEP_SUMMARY, and one annotation per
# finding: inline when the Target is a repo file (Helm templates and values),
# job-level otherwise (rendered overlays). Blocking findings are errors.
set -euo pipefail

case "${FAIL_ON}" in
  critical) BLOCK='["CRITICAL"]' ;;
  high)     BLOCK='["CRITICAL","HIGH"]' ;;
  medium|moderate) BLOCK='["CRITICAL","HIGH","MEDIUM"]' ;;
  low)      BLOCK='["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"]' ;;
  none)     BLOCK='[]' ;;
  *) echo "::error title=trivy::invalid fail-on-severity (critical|high|medium|low|none)"; exit 1 ;;
esac
SCAN_ERRORS="${SCAN_ERRORS:-0}"
[[ "${SCAN_ERRORS}" =~ ^[0-9]+$ ]] || SCAN_ERRORS=1

write_outputs() {
  { echo "critical-count=$1"; echo "high-count=$2"; echo "medium-count=$3"; echo "low-count=$4"
    echo "secret-count=$5"; echo "max-severity=$6"; } >> "${GITHUB_OUTPUT:-/dev/null}"
}
# Highest of two severities (empty counts as none).
rank() { case "$1" in critical) echo 4 ;; high) echo 3 ;; medium) echo 2 ;; low) echo 1 ;; *) echo 0 ;; esac; }
higher() { if [ "$(rank "$1")" -ge "$(rank "$2")" ]; then echo "${1:-none}"; else echo "$2"; fi; }

shopt -s nullglob
files=("${RESULTS_DIR}"/*.json)
if [ "${#files[@]}" -eq 0 ]; then
  write_outputs 0 0 0 0 0 "$(higher none "${IMAGE_MAX:-}")"
  if [ "${SCAN_ERRORS}" -gt 0 ]; then
    echo "::error title=trivy::${SCAN_ERRORS} render or scan step(s) failed; see the errors above."; exit 1
  fi
  if [ "${FAIL_ON}" = none ]; then
    echo "::warning title=trivy::nothing scanned: no Helm chart under charts-dir and no Kustomize overlay under kustomize-dir"; exit 0
  fi
  echo "::error title=trivy::nothing scanned: no Helm chart under charts-dir and no Kustomize overlay under kustomize-dir"; exit 1
fi
for f in "${files[@]}"; do
  jq -e 'has("SchemaVersion")' "${f}" >/dev/null 2>&1 || { echo "::error title=trivy::$(basename "${f}") is not trivy JSON"; write_outputs 0 0 0 0 0 "$(higher none "${IMAGE_MAX:-}")"; exit 1; }
done

# Escape workflow-command data and properties (%, CR, LF; ',' and ':' too in
# properties) so text from the scanned repo cannot end or forge a command.
# shellcheck disable=SC2016  # jq program, not shell
JQ_DEFS='def esc: tostring | gsub("%";"%25") | gsub("\r";"%0D") | gsub("\n";"%0A");
def prop: esc | gsub(":";"%3A") | gsub(",";"%2C");
def fails: .Results[]? | .Target as $t | .Misconfigurations[]? | select(.Status == "FAIL") | . + {t: $t, sev: (.Severity // "UNKNOWN")};'

read -r CRIT HIGH MED LOW UNK SECRETS BLOCKED < <(jq -rn --argjson b "${BLOCK}" "${JQ_DEFS}"'
  [inputs] as $all | [$all[] | fails] as $m
  | [($m | map(select(.sev == "CRITICAL")) | length), ($m | map(select(.sev == "HIGH")) | length),
     ($m | map(select(.sev == "MEDIUM")) | length), ($m | map(select(.sev == "LOW")) | length),
     ($m | map(select(.sev != "CRITICAL" and .sev != "HIGH" and .sev != "MEDIUM" and .sev != "LOW")) | length),
     ([$all[] | .Results[]?.Secrets[]?] | length),
     ($m | map(select(.sev as $s | $b | index($s))) | length)] | @tsv' "${files[@]}")
[[ "${BLOCKED:-}" =~ ^[0-9]+$ ]] || { echo "::error title=trivy::could not read the result files"; exit 1; }

if   [ "${CRIT}" -gt 0 ]; then MAX=critical
elif [ "${HIGH}" -gt 0 ]; then MAX=high
elif [ "${MED}"  -gt 0 ]; then MAX=medium
elif [ "${LOW}" -gt 0 ] || [ "${UNK}" -gt 0 ]; then MAX=low
else MAX=none; fi
MAX="$(higher "${MAX}" "${IMAGE_MAX:-}")"

# Targets that are repo files get inline annotations; the rest are job-level.
mapfile -t targets < <(jq -r '.Results[]?.Target // empty' "${files[@]}" | sort -u)
present=()
for t in "${targets[@]}"; do [ -f "${t}" ] && present+=("${t}"); done
PRESENT="$(printf '%s\n' "${present[@]}" | jq -R . | jq -sc 'map(select(. != ""))')"
SECRET_KIND=error; [ "${FAIL_ON}" = none ] && SECRET_KIND=warning

jq -rn --argjson b "${BLOCK}" --argjson files "${PRESENT}" --arg sk "${SECRET_KIND}" "${JQ_DEFS}"'
  inputs
  | ((fails
      | (if (.sev as $s | $b | index($s)) then "error" elif .sev == "CRITICAL" or .sev == "HIGH" then "warning" else "notice" end) as $k
      | ("trivy " + .sev + " " + (.ID // "") | prop) as $title
      | ((.Title // "") + ": " + ((.Message // "") | .[0:250])) as $text
      | if (.t as $t | $files | index($t)) then "::\($k) file=\(.t | prop),line=\(.CauseMetadata.StartLine // 1),title=\($title)::\($text | esc)"
        else "::\($k) title=\($title)::\($text + " in " + .t | esc)" end),
     (.Results[]? | .Target as $t | .Secrets[]?
      | ("trivy secret " + (.RuleID // "") | prop) as $title
      | if ($files | index($t)) then "::\($sk) file=\($t | prop),line=\(.StartLine // 1),title=\($title)::\(.Title // "secret" | esc)"
        else "::\($sk) title=\($title)::\((.Title // "secret") + " in " + $t + ":" + (.StartLine // 0 | tostring) | esc)" end))' "${files[@]}"

{
  echo "## Trivy Helm / Kustomize scan"
  echo
  echo "| Misconfiguration severity | Count |"
  echo "|---|---|"
  echo "| CRITICAL | ${CRIT} |"
  echo "| HIGH | ${HIGH} |"
  echo "| MEDIUM | ${MED} |"
  echo "| LOW | ${LOW} |"
  echo "| UNKNOWN | ${UNK} |"
  echo "| Secrets | ${SECRETS} |"
  echo
  echo "Result files: ${#files[@]}; failed render or scan steps: ${SCAN_ERRORS}. Gate: \`fail-on-severity: ${FAIL_ON}\`; highest (with images): \`${MAX}\`. Image CVEs are summarised by the image gate."
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

write_outputs "${CRIT}" "${HIGH}" "${MED}" "${LOW}" "${SECRETS}" "${MAX}"
echo "trivy misconfigurations: critical ${CRIT}, high ${HIGH}, medium ${MED}, low ${LOW}, unknown ${UNK}; secrets ${SECRETS}; scan errors ${SCAN_ERRORS}; threshold '${FAIL_ON}'"

rc=0
if [ "${SCAN_ERRORS}" -gt 0 ]; then
  echo "::error title=trivy::${SCAN_ERRORS} render or scan step(s) failed; see the errors above."; rc=1
fi
if [ "${FAIL_ON}" != none ] && [ "${SECRETS}" -gt 0 ]; then
  echo "::error title=trivy::${SECRETS} secret(s) found in chart sources or rendered overlays."; rc=1
fi
if [ "${BLOCKED}" -gt 0 ]; then
  echo "::error title=trivy::${BLOCKED} misconfiguration(s) at or above '${FAIL_ON}' severity."; rc=1
fi
exit "${rc}"
