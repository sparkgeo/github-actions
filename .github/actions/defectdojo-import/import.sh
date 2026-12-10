#!/usr/bin/env bash
# Re-imports one findings file into DefectDojo (issue #185). Inputs via env:
# DD_URL, DD_TOKEN (either empty: skip), FILE, SCAN_TYPE, TEST_TITLE,
# PRODUCT, PRODUCT_TYPE, ENGAGEMENT, ENVIRONMENT, TAGS (comma-separated),
# MIN_SEVERITY, CLOSE_OLD, PUSH_JIRA. Writes imported, test-id, created,
# closed, reactivated and untouched to GITHUB_OUTPUT.
#
# reimport-scan with auto_create_context creates the product, engagement and
# test on first use, then re-imports into the latest test of the engagement
# with the same scan type and test title. With close_old_findings a finding
# missing from this file is closed (the Fix outcome); a closed finding that
# comes back is reactivated. Risk-accepted, false-positive and out-of-scope
# findings keep their status either way.
set -euo pipefail

out() { echo "$1=$2" >> "${GITHUB_OUTPUT:-/dev/null}"; }

if [ -z "${DD_URL:-}" ] || [ -z "${DD_TOKEN:-}" ]; then
  if [ -n "${DD_URL:-}${DD_TOKEN:-}" ]; then
    echo "::warning title=defectdojo-import::only one of DEFECTDOJO_URL and DEFECTDOJO_TOKEN is set; import skipped"
  fi
  echo "DefectDojo not configured (DEFECTDOJO_URL / DEFECTDOJO_TOKEN unset); import skipped"
  echo "DefectDojo import skipped: DEFECTDOJO_URL and DEFECTDOJO_TOKEN are not set." >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  out imported false
  exit 0
fi
if [[ ! "${DD_URL}" =~ ^https:// && ! "${DD_URL}" =~ ^http://(localhost|127\.0\.0\.1)(:[0-9]+)?(/|$) ]]; then
  echo "::error title=defectdojo-import::DEFECTDOJO_URL must be https (http only for localhost)"
  exit 1
fi
[ -s "${FILE}" ] || { echo "::error title=defectdojo-import::findings file '${FILE}' is missing or empty"; exit 1; }

case "${ENVIRONMENT}" in  # DefectDojo's default environment names
  production) env_name=Production ;;
  staging) env_name=Staging ;;
  development) env_name=Development ;;
  test) env_name=Test ;;
  *) echo "::error title=defectdojo-import::environment must be production, staging, development or test"; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
# The token goes in a header file, not on curl's command line.
printf 'Authorization: Token %s\n' "${DD_TOKEN}" > "${TMP}/auth"
chmod 600 "${TMP}/auth"

# --form-string: text values are sent as is, never parsed for @file, <file
# or ;type= / ;headers= attributes. Only the findings file uses -F.
form=(
  --form-string "scan_type=${SCAN_TYPE}" -F "file=@${FILE}"
  --form-string "product_name=${PRODUCT}" --form-string "product_type_name=${PRODUCT_TYPE}"
  --form-string "engagement_name=${ENGAGEMENT}"
  --form-string "auto_create_context=true" --form-string "environment=${env_name}"
  --form-string "close_old_findings=${CLOSE_OLD}"
  --form-string "minimum_severity=${MIN_SEVERITY}" --form-string "push_to_jira=${PUSH_JIRA}"
  --form-string "active=true" --form-string "verified=false" --form-string "apply_tags_to_findings=true"
  # Respond once deduplication has run, so the counts below are final.
  --form-string "deduplication_execution_mode=async_wait"
)
[ -z "${TEST_TITLE:-}" ] || form+=(--form-string "test_title=${TEST_TITLE}")
IFS=',' read -ra tags <<< "${TAGS:-}"
for t in "${tags[@]}" "env:${ENVIRONMENT}"; do
  t="${t#"${t%%[![:space:]]*}"}"; t="${t%"${t##*[![:space:]]}"}"  # trim
  [ -z "${t}" ] || form+=(--form-string "tags=${t}")
done

code="$(curl -sS -o "${TMP}/resp.json" -w '%{http_code}' -X POST -H @"${TMP}/auth" "${form[@]}" \
  "${DD_URL%/}/api/v2/reimport-scan/")"
if [ "${code}" -lt 200 ] || [ "${code}" -ge 300 ]; then
  echo "::error title=defectdojo-import::reimport-scan returned HTTP ${code}: $(head -c 500 "${TMP}/resp.json")"
  exit 1
fi

# Re-import into an existing test returns statistics.before and, unless the
# instance disables TRACK_IMPORT_HISTORY, statistics.delta.<action>.total.total.
# The first import (new test) has no statistics.before: all of it is new.
read -r test_id created closed reactivated untouched < <(jq -r '
  def n(k): .statistics.delta[k].total.total // 0;
  if .statistics.delta then [.test, n("created"), n("closed"), n("reactivated"), n("untouched")]
  elif .statistics.before then [.test, "unknown", "unknown", "unknown", "unknown"]
  else [.test, (.statistics.after.total.total // 0), 0, 0, 0] end | @tsv' "${TMP}/resp.json")
if [ "$(jq -r '.deduplication_complete // true' "${TMP}/resp.json")" = "false" ]; then
  echo "::warning title=defectdojo-import::DefectDojo answered before deduplication finished; counts may change"
fi
out imported true
out test-id "${test_id}"
out created "${created}"
out closed "${closed}"
out reactivated "${reactivated}"
out untouched "${untouched}"
{
  echo "### DefectDojo import"
  echo
  echo "| Product | Engagement | Scan type | Test | New | Closed | Reactivated | Unchanged |"
  echo "|---|---|---|---|---|---|---|---|"
  echo "| ${PRODUCT} | ${ENGAGEMENT} (${env_name}) | ${SCAN_TYPE} | ${test_id} | ${created} | ${closed} | ${reactivated} | ${untouched} |"
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "DefectDojo test ${test_id}: ${created} new, ${closed} closed, ${reactivated} reactivated, ${untouched} unchanged"
