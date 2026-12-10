#!/usr/bin/env bash
# checkov gate. Inputs via env: RESULTS_JSON (checkov -o json output),
# FAIL_ON (critical|high|medium|low|none), DIRECTORY (scanned dir, for
# annotation paths). Writes failed-count, passed-count, skipped-count and
# parsing-errors to GITHUB_OUTPUT.
#
# checkov only attaches severities when run with a Prisma Cloud API key
# (BC_API_KEY); the community CLI reports every failed check with severity
# null. Per docs/gate-policy.md a finding counts at its own severity when
# checkov gives one and as `high` when it does not, so without a key
# high|medium|low fail on any finding and critical never does. Files checkov
# cannot parse are not scanned, so they block like a finding at
# high|medium|low. FRAMEWORKS (the frameworks input) is optional: when it
# asks for helm or kustomize and DIRECTORY holds a chart or overlay, a
# missing report for that framework blocks too (checkov skips it silently
# when the helm or kustomize binary is missing).
set -euo pipefail

case "${FAIL_ON}" in
  critical) THRESHOLD=4; BLOCKING=false ;;
  high) THRESHOLD=3; BLOCKING=true ;;
  medium) THRESHOLD=2; BLOCKING=true ;;
  low) THRESHOLD=1; BLOCKING=true ;;
  none) THRESHOLD=99; BLOCKING=false ;;
  *) echo "::error title=checkov::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac

LEVEL=warning
[ "${BLOCKING}" = "true" ] && LEVEL=error

REPORTED="$(jq -r '[if type == "array" then .[] else . end | .check_type? // empty] | join(",")' "${RESULTS_JSON}")"
FRAMEWORKS_LIST="${FRAMEWORKS:-}"; FRAMEWORKS_LIST="${FRAMEWORKS_LIST//,/ }"
# helm and kustomize call an external binary; without it checkov drops the
# framework with no error. A chart or overlay in DIRECTORY with no report of
# that type means it was not scanned.
MISSING=()
for fw in ${FRAMEWORKS_LIST}; do
  case "${fw}" in
    helm) pattern='Chart.yaml' ;;
    kustomize) pattern='kustomization.y*ml' ;;
    *) continue ;;
  esac
  if [[ ",${REPORTED}," != *",${fw},"* ]] && [ -n "$(find "${DIRECTORY}" -name "${pattern}" -print -quit)" ]; then
    echo "::${LEVEL} title=checkov::frameworks asks for ${fw} and '${DIRECTORY}' has a ${pattern}, but checkov produced no ${fw} report; is the ${fw} binary on the runner?"
    MISSING+=("${fw}")
  fi
done

# checkov writes only a bare summary ({"passed":0,...,"resource_count":0},
# no check_type) when the directory holds no file of the chosen frameworks.
if jq -e 'type == "object" and (has("check_type") | not) and .resource_count == 0' "${RESULTS_JSON}" > /dev/null; then
  echo "::warning title=checkov::no files of the selected frameworks found under '${DIRECTORY}'; nothing scanned"
  printf 'failed-count=0\npassed-count=0\nskipped-count=0\nparsing-errors=0\n' >> "${GITHUB_OUTPUT}"
  if [ "${BLOCKING}" = "true" ] && [ "${#MISSING[@]}" -gt 0 ]; then exit 1; fi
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
    def sum(f): [all | .summary | f] | if length > 0 and all(type == "number") then add else "missing" end;
    def rank: {"critical": 4, "high": 3, "medium": 2, "low": 1}[(. // "high") | ascii_downcase] // 3;'
# checkov emits one object per framework when several ran, else one object.
# Severity null (no API key) or a value outside the four levels counts as high.
ROWS="$(jq -r "${JQ}"' all | .results.failed_checks[]?
  | [(.file_path | p), ((.file_line_range[0] // 1) | tonumber? // 1 | tostring),
     (.check_id | p), (.resource | m), ((.check_name // "") | m),
     (.severity | rank | tostring), ((.severity // "") | ascii_downcase | m)] | join("\u001f")' "${RESULTS_JSON}")"
RATED="$(jq "${JQ}"' [all | .results.failed_checks[]? | select(.severity != null)] | length' "${RESULTS_JSON}")"
FAILED="$(jq -r "${JQ}"' sum(.failed?)' "${RESULTS_JSON}")"
PASSED="$(jq -r "${JQ}"' sum(.passed?)' "${RESULTS_JSON}")"
SKIPPED="$(jq -r "${JQ}"' sum(.skipped?)' "${RESULTS_JSON}")"
PARSE_ERRORS="$(jq -r "${JQ}"' sum(.parsing_errors? // 0)' "${RESULTS_JSON}")"
# Fail closed if any report lacks its counts.
for n in "${FAILED}" "${PASSED}" "${SKIPPED}" "${PARSE_ERRORS}"; do
  [[ "${n}" =~ ^[0-9]+$ ]] || { echo "::error title=checkov::unparsable checkov output (failed '${FAILED}', passed '${PASSED}', skipped '${SKIPPED}', parsing errors '${PARSE_ERRORS}')"; exit 1; }
done

# checkov paths are relative to --directory with a leading slash; annotation
# paths must be repo-relative with no leading "./".
PREFIX="${DIRECTORY%/}"; PREFIX="${PREFIX#./}"
if [ "${PREFIX}" = "." ] || [ -z "${PREFIX}" ]; then PREFIX=""; else PREFIX="${PREFIX}/"; fi
BLOCKED=0
while IFS=$'\x1f' read -r file line check resource name rank sev; do
  [ -n "${file:-}" ] || continue
  level=warning
  if [ "${rank}" -ge "${THRESHOLD}" ]; then level=error; BLOCKED=$((BLOCKED + 1)); fi
  echo "::${level} file=${PREFIX}${file#/},line=${line},title=checkov ${check}${sev:+ (${sev})}::${resource}: ${name}"
done <<< "${ROWS}"
if [ "${PARSE_ERRORS}" -gt 0 ]; then
  echo "::${LEVEL} title=checkov::checkov could not parse ${PARSE_ERRORS} file(s); their resources were not scanned. See the scan log for the file names."
fi

{
  echo "failed-count=${FAILED}"
  echo "passed-count=${PASSED}"
  echo "skipped-count=${SKIPPED}"
  echo "parsing-errors=${PARSE_ERRORS}"
} >> "${GITHUB_OUTPUT}"
echo "checkov: ${FAILED} failed (${BLOCKED} at or above '${FAIL_ON}'), ${PASSED} passed, ${SKIPPED} skipped, ${PARSE_ERRORS} parsing error(s)"

if [ "${FAIL_ON}" = "critical" ] && [ "${FAILED}" -gt 0 ] && [ "${RATED}" -eq 0 ]; then
  echo "::notice title=checkov::findings count as high without a Prisma Cloud API key, so fail-on-severity=critical never blocks; use high to enforce"
fi
if [ "${BLOCKED}" -gt 0 ] || { [ "${BLOCKING}" = "true" ] && { [ "${PARSE_ERRORS}" -gt 0 ] || [ "${#MISSING[@]}" -gt 0 ]; }; }; then
  echo "::error title=checkov::${BLOCKED} failed check(s) at or above '${FAIL_ON}', ${PARSE_ERRORS} unparsable file(s), ${#MISSING[@]} framework(s) not scanned (${MISSING[*]:-none})."
  exit 1
fi
