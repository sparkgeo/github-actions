#!/usr/bin/env bash
# checkov gate. Inputs via env: RESULTS_JSON (checkov -o json output),
# FAIL_ON (critical|high|medium|low|none), DIRECTORY (scanned dir, for
# annotation paths). Writes failed-count and passed-count to GITHUB_OUTPUT.
#
# checkov only attaches severities when run with a Prisma Cloud API key; the
# community CLI reports every failed check with severity null. Per
# docs/gate-policy.md every checkov finding therefore counts as `high`:
# high|medium|low fail on any finding, critical and none never fail.
set -euo pipefail

case "${FAIL_ON}" in
  critical|none) BLOCKING=false ;;
  high|medium|moderate|low) BLOCKING=true ;;
  *) echo "::error title=checkov::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac

# File paths, resource names and check names come from the scanned PR's IaC:
# escape them as workflow-command data so they cannot start a new command or
# add annotation properties (property values also escape ":" and ",").
# shellcheck disable=SC2016  # jq program, not shell
JQ='def m: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
    def p: m | gsub(":"; "%3A") | gsub(","; "%2C");
    def all: if type=="array" then .[] else . end;'
# checkov emits one object per framework when several ran, else one object.
ROWS="$(jq -r "${JQ}"' all | .results.failed_checks[]?
  | [(.file_path | p), ((.file_line_range[0] // 1) | tonumber? // 1 | tostring),
     (.check_id | p), (.resource | m), ((.check_name // "") | m)] | join("\t")' "${RESULTS_JSON}")"
FAILED="$(jq "${JQ}"' [all | .summary.failed] | add // 0' "${RESULTS_JSON}")"
PASSED="$(jq "${JQ}"' [all | .summary.passed] | add // 0' "${RESULTS_JSON}")"
SKIPPED="$(jq "${JQ}"' [all | .summary.skipped] | add // 0' "${RESULTS_JSON}")"
# Fail closed if the results held no counts to compare.
for n in "${FAILED}" "${PASSED}" "${SKIPPED}"; do
  [[ "${n}" =~ ^[0-9]+$ ]] || { echo "::error title=checkov::unparsable checkov output (failed '${FAILED}', passed '${PASSED}', skipped '${SKIPPED}')"; exit 1; }
done

LEVEL=warning
[ "${BLOCKING}" = "true" ] && LEVEL=error
while IFS=$'\t' read -r file line check resource name; do
  [ -n "${file:-}" ] || continue
  # checkov paths are relative to --directory with a leading slash.
  echo "::${LEVEL} file=${DIRECTORY%/}/${file#/},line=${line},title=checkov ${check}::${resource}: ${name}"
done <<< "${ROWS}"

{
  echo "failed-count=${FAILED}"
  echo "passed-count=${PASSED}"
  echo "skipped-count=${SKIPPED}"
} >> "${GITHUB_OUTPUT}"
echo "checkov: ${FAILED} failed, ${PASSED} passed, ${SKIPPED} skipped; threshold '${FAIL_ON}'"

if [ "${FAIL_ON}" = "critical" ] && [ "${FAILED}" -gt 0 ]; then
  echo "::notice title=checkov::findings count as high without a Prisma Cloud API key, so fail-on-severity=critical never blocks; use high to enforce"
fi
if [ "${BLOCKING}" = "true" ] && [ "${FAILED}" -gt 0 ]; then
  echo "::error title=checkov::${FAILED} failed check(s) at or above '${FAIL_ON}' severity."
  exit 1
fi
