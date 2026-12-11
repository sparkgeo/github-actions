#!/usr/bin/env bash
# checkov gate. Inputs via env: RESULTS_JSON (checkov -o json output),
# FAIL_ON (critical|high|medium|low|none), DIRECTORY (scanned dir, for
# annotation paths). Writes failed-count, passed-count, skipped-count and
# parsing-errors to GITHUB_OUTPUT.
#
# checkov only attaches severities when run with a Prisma Cloud API key; the
# community CLI reports every failed check with severity null. Per
# docs/gate-policy.md every checkov finding therefore counts as `high`:
# high|medium|low fail on any finding, critical and none never fail. Files
# checkov cannot parse are not scanned, so they block at every threshold.
set -euo pipefail

case "${FAIL_ON}" in
  critical|none) BLOCKING=false ;;
  high|medium|low) BLOCKING=true ;;
  *) echo "::error title=checkov::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac

# checkov writes only a bare summary ({"passed":0,...,"resource_count":0},
# no check_type) when the directory holds no file of the chosen frameworks.
if jq -e 'type == "object" and (has("check_type") | not) and .resource_count == 0' "${RESULTS_JSON}" > /dev/null; then
  echo "::warning title=checkov::no files of the selected frameworks found under '${DIRECTORY}'; nothing scanned"
  printf 'failed-count=0\npassed-count=0\nskipped-count=0\nparsing-errors=0\n' >> "${GITHUB_OUTPUT}"
  exit 0
fi

# File paths, resource names and check names come from the scanned PR's IaC:
# escape them as workflow-command data so they cannot start a new command or
# add annotation properties (property values also escape ":" and ",").
# Fields are joined with \x1f, which is not IFS whitespace, so empty fields
# keep their place.
# shellcheck disable=SC2016  # jq program, not shell
JQ='def m: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
    def p: m | gsub(":"; "%3A") | gsub(","; "%2C");
    def all: if type=="array" then .[] else . end;
    def sum(f): [all | .summary | f] | if length > 0 and all(type == "number") then add else "missing" end;'
# checkov emits one object per framework when several ran, else one object.
ROWS="$(jq -r "${JQ}"' all | .results.failed_checks[]?
  | [(.file_path | p), ((.file_line_range[0] // 1) | tonumber? // 1 | tostring),
     (.check_id | p), (.resource | m), ((.check_name // "") | m)] | join("\u001f")' "${RESULTS_JSON}")"
FAILED="$(jq -r "${JQ}"' sum(.failed?)' "${RESULTS_JSON}")"
PASSED="$(jq -r "${JQ}"' sum(.passed?)' "${RESULTS_JSON}")"
SKIPPED="$(jq -r "${JQ}"' sum(.skipped?)' "${RESULTS_JSON}")"
PARSE_ERRORS="$(jq -r "${JQ}"' sum(.parsing_errors? // 0)' "${RESULTS_JSON}")"
# Fail closed if any report lacks its counts.
for n in "${FAILED}" "${PASSED}" "${SKIPPED}" "${PARSE_ERRORS}"; do
  [[ "${n}" =~ ^[0-9]+$ ]] || { echo "::error title=checkov::unparsable checkov output (failed '${FAILED}', passed '${PASSED}', skipped '${SKIPPED}', parsing errors '${PARSE_ERRORS}')"; exit 1; }
done

LEVEL=warning
[ "${BLOCKING}" = "true" ] && LEVEL=error
# checkov paths are relative to --directory with a leading slash; annotation
# paths must be repo-relative with no leading "./".
PREFIX="${DIRECTORY%/}"; PREFIX="${PREFIX#./}"
if [ "${PREFIX}" = "." ] || [ -z "${PREFIX}" ]; then PREFIX=""; else PREFIX="${PREFIX}/"; fi
while IFS=$'\x1f' read -r file line check resource name; do
  [ -n "${file:-}" ] || continue
  echo "::${LEVEL} file=${PREFIX}${file#/},line=${line},title=checkov ${check}::${resource}: ${name}"
done <<< "${ROWS}"
if [ "${PARSE_ERRORS}" -gt 0 ]; then
  echo "::error title=checkov::checkov could not parse ${PARSE_ERRORS} file(s); their resources were not scanned. See the scan log for the file names."
fi

{
  echo "failed-count=${FAILED}"
  echo "passed-count=${PASSED}"
  echo "skipped-count=${SKIPPED}"
  echo "parsing-errors=${PARSE_ERRORS}"
} >> "${GITHUB_OUTPUT}"
echo "checkov: ${FAILED} failed, ${PASSED} passed, ${SKIPPED} skipped, ${PARSE_ERRORS} parsing error(s); threshold '${FAIL_ON}'"

if [ "${FAIL_ON}" = "critical" ] && [ "${FAILED}" -gt 0 ]; then
  echo "::notice title=checkov::findings count as high without a Prisma Cloud API key, so fail-on-severity=critical never blocks; use high to enforce"
fi
# An unparsed file is an unscanned file: fail closed whatever the threshold.
if [ "${PARSE_ERRORS}" -gt 0 ]; then
  echo "::error title=checkov::${PARSE_ERRORS} unparsable file(s); fix or exclude them (threshold '${FAIL_ON}' does not apply)."
  exit 1
fi
if [ "${BLOCKING}" = "true" ] && [ "${FAILED}" -gt 0 ]; then
  echo "::error title=checkov::${FAILED} failed check(s) and ${PARSE_ERRORS} unparsable file(s) at threshold '${FAIL_ON}'."
  exit 1
fi
