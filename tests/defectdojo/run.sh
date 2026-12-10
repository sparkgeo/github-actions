#!/usr/bin/env bash
# DefectDojo hand-off checks (issue #185).
#   run.sh skip         import.sh guards, no network: URL or token unset
#                       skips (imported=false), bad URL, file or environment
#                       fails before any request
#   run.sh integration  against tests/defectdojo/docker-compose.yml (started
#                       by the CI job): SARIF import, identical re-import
#                       deduplicates, fixed re-import closes, the finding
#                       coming back is reactivated, a test title keeps its own
#                       test, Trivy import, root-cause tags, semgrep JSON
#                       import, bad token, SLA
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
IMPORT="${ROOT}/.github/actions/defectdojo-import/import.sh"
F="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
URL="http://localhost:8080"

imp() {  # <file> <scan type> [VAR=value ...]: runs import.sh, outputs in $TMP/out
  local file="$1" type="$2"; shift 2
  : > "${TMP}/out"
  env GITHUB_OUTPUT="${TMP}/out" DD_URL="${DD_URL:-}" DD_TOKEN="${DD_TOKEN:-}" FILE="${file}" SCAN_TYPE="${type}" \
    PRODUCT=ci-fixture PRODUCT_TYPE=Sparkgeo ENGAGEMENT=ci ENVIRONMENT=staging TAGS="dependency:fixture, iac-module:modules/app" \
    MIN_SEVERITY=Info CLOSE_OLD=true PUSH_JIRA=false "$@" bash "${IMPORT}"
}
o() { grep "^$1=" "${TMP}/out" | cut -d= -f2-; }
imp_as() { local DD_URL="$1" DD_TOKEN="$2"; shift 2; imp "$@"; }  # <url> <token> <imp args>
must_fail() {  # <message> <expected error text> <command...>: fails unless the command fails with that text
  local msg="$1" want="$2"; shift 2
  if "$@" > "${TMP}/err" 2>&1; then fail "${msg}: succeeded"; fi
  grep -qF -- "${want}" "${TMP}/err" || fail "${msg}: $(cat "${TMP}/err")"
}
api() { curl -sS --fail-with-body -H "Authorization: Token ${DD_TOKEN}" "${URL}/api/v2/$1"; }

case "${1:-}" in
  skip)
    DD_URL='' DD_TOKEN='' imp "${F}/findings.sarif" SARIF > /dev/null
    [ "$(o imported)" = "false" ] || fail "unconfigured import did not skip"
    # One of the two set: skipped with a warning, no request.
    DD_URL="${URL}" DD_TOKEN='' imp "${F}/findings.sarif" SARIF > "${TMP}/err"
    [ "$(o imported)" = "false" ] || fail "URL without token did not skip"
    grep -q 'only one of DEFECTDOJO_URL and DEFECTDOJO_TOKEN' "${TMP}/err" || fail "no half-configured warning"
    DD_URL='' DD_TOKEN=x imp "${F}/findings.sarif" SARIF > /dev/null
    [ "$(o imported)" = "false" ] || fail "token without URL did not skip"
    # These fail before any request (port 1 would refuse a connection anyway).
    must_fail "plain http to a remote host" "must be https" \
      imp_as http://dd.example.com x "${F}/findings.sarif" SARIF
    must_fail "localhost userinfo pointing at a remote host" "must be https" \
      imp_as 'http://localhost:x@dd.example.com/' x "${F}/findings.sarif" SARIF
    : > "${TMP}/empty.sarif"
    must_fail "missing findings file" "is missing or empty" \
      imp_as http://localhost:1 x "${TMP}/absent.sarif" SARIF
    must_fail "empty findings file" "is missing or empty" \
      imp_as http://localhost:1 x "${TMP}/empty.sarif" SARIF
    must_fail "unknown environment" "environment must be" \
      imp_as http://localhost:1 x "${F}/findings.sarif" SARIF ENVIRONMENT=prod
    echo "skip checks passed"
    ;;
  integration)
    DD_TOKEN="$(curl -sS --fail-with-body -X POST -H 'Content-Type: application/json' \
      -d '{"username":"admin","password":"ci-only-admin-password"}' "${URL}/api/v2/api-token-auth/" | jq -r .token)"
    export DD_URL="${URL}" DD_TOKEN

    echo "== first SARIF import creates the product, engagement, test and 2 findings"
    imp "${F}/findings.sarif" SARIF
    [ "$(o created)" = "2" ] || fail "created $(o created), want 2: $(cat "${TMP}/out")"
    test_id="$(o test-id)"

    echo "== identical re-import deduplicates"
    imp "${F}/findings.sarif" SARIF
    [ "$(o test-id)" = "${test_id}" ] || fail "re-import went to test $(o test-id), want ${test_id}"
    [ "$(o created)" = "0" ] || fail "re-import created: $(cat "${TMP}/out")"
    [ "$(o untouched)" = "2" ] || fail "re-import untouched: $(cat "${TMP}/out")"
    [ "$(api "findings/?test=${test_id}&active=true" | jq .count)" = "2" ] || fail "active findings after re-import"

    echo "== re-import without FX002 closes it (the Fix outcome)"
    imp "${F}/findings-fixed.sarif" SARIF
    [ "$(o closed)" = "1" ] || fail "fixed re-import: $(cat "${TMP}/out")"
    [ "$(api "findings/?test=${test_id}&active=true" | jq .count)" = "1" ] || fail "active findings after fix"

    echo "== FX002 back in the file is reactivated, not left closed"
    imp "${F}/findings.sarif" SARIF
    [ "$(o reactivated)" = "1" ] && [ "$(o created)" = "0" ] || fail "regressed re-import: $(cat "${TMP}/out")"
    [ "$(api "findings/?test=${test_id}&active=true" | jq .count)" = "2" ] || fail "active findings after regression"

    echo "== a test title gets its own test; its import closes nothing in the other"
    imp "${F}/findings-fixed.sarif" SARIF TEST_TITLE="Second tool"
    titled_test="$(o test-id)"
    [ "${titled_test}" != "${test_id}" ] || fail "titled import shared test ${test_id}"
    [ "$(api "findings/?test=${test_id}&active=true" | jq .count)" = "2" ] || fail "titled import closed findings of test ${test_id}"

    echo "== Trivy import lands in its own test with the root-cause tags"
    imp "${F}/trivy.json" "Trivy Scan" TAGS="base-image:sha256:1111111111111111111111111111111111111111111111111111111111111111"
    [ "$(o created)" = "1" ] || fail "trivy: $(cat "${TMP}/out")"
    trivy_test="$(o test-id)"
    [ "${trivy_test}" != "${test_id}" ] || fail "trivy shared the SARIF test"
    tags="$(api "findings/?test=${trivy_test}" | jq -r '.results[0].tags | join(",")')"
    grep -q 'base-image:sha256:1111' <<< "${tags}" || fail "finding tags: ${tags}"
    grep -q 'env:staging' <<< "${tags}" || fail "env tag missing: ${tags}"
    [ "$(api "findings/?test=${trivy_test}" | jq -r '.results[0].severity')" = "High" ] || fail "trivy severity"
    [ "$(api "findings/?test=${test_id}&active=true" | jq .count)" = "2" ] || fail "Trivy import closed SARIF findings"

    echo "== semgrep JSON (sast-precommit.yml, #20): own test, ERROR is High, WARNING is Medium"
    imp "${F}/semgrep.json" "Semgrep JSON Report" TEST_TITLE="semgrep ."
    [ "$(o created)" = "2" ] || fail "semgrep: $(cat "${TMP}/out")"
    semgrep_test="$(o test-id)"
    [ "${semgrep_test}" != "${test_id}" ] && [ "${semgrep_test}" != "${trivy_test}" ] || fail "semgrep shared a test"
    [ "$(api "findings/?test=${semgrep_test}&ordering=line" | jq -r '[.results[].severity] | sort | join(",")')" = "High,Medium" ] || fail "semgrep severities"
    imp "${F}/semgrep.json" "Semgrep JSON Report" TEST_TITLE="semgrep ."
    [ "$(o created)" = "0" ] && [ "$(o untouched)" = "2" ] || fail "semgrep re-import: $(cat "${TMP}/out")"
    jq '.results |= .[:1]' "${F}/semgrep.json" > "${TMP}/semgrep-fixed.json"
    imp "${TMP}/semgrep-fixed.json" "Semgrep JSON Report" TEST_TITLE="semgrep ."
    [ "$(o closed)" = "1" ] || fail "semgrep finding fixed: $(cat "${TMP}/out")"
    imp "${F}/semgrep.json" "Semgrep JSON Report" TEST_TITLE="semgrep ."
    [ "$(o reactivated)" = "1" ] && [ "$(o created)" = "0" ] || fail "semgrep finding back: $(cat "${TMP}/out")"

    echo "== a bad token fails with the HTTP status"
    # DRF token auth sends no WWW-Authenticate header, so an invalid token is a 403.
    must_fail "bad token" "returned HTTP 403" \
      imp_as "${URL}" not-a-token "${F}/findings.sarif" SARIF

    echo "== SLA setup assigns the non-production configuration"
    bash "${ROOT}/docs/defectdojo-sla-setup.sh" non-production ci-fixture
    bash "${ROOT}/docs/defectdojo-sla-setup.sh" non-production ci-fixture > /dev/null  # idempotent
    sla="$(api "products/?name=ci-fixture" | jq -r '.results[0].sla_configuration')"
    cfg="$(api "sla_configurations/${sla}/")"
    [ "$(jq -r .name <<< "${cfg}")" = "Sparkgeo non-production" ] || fail "sla name: ${cfg}"
    [ "$(jq -r '[.critical,.high,.medium,.low]|join(",")' <<< "${cfg}")" = "7,30,90,90" ] || fail "sla days: ${cfg}"
    [ "$(api "sla_configurations/?limit=1000" | jq '[.results[] | select(.name | startswith("Sparkgeo"))] | length')" = "2" ] \
      || fail "SLA configurations duplicated"
    echo "all DefectDojo integration checks passed"
    ;;
  *) echo "usage: run.sh skip|integration" >&2; exit 2 ;;
esac
