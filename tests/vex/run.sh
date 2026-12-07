#!/usr/bin/env bash
# VEX (issue #232). Fixture: an SBOM with certifi 2022.12.7. One reviewed
# statement marks GHSA-xqr8-7jwr-rhp7 (CVE-2023-37920, High) not_affected.
# Checks vex.py (schema, staleness, CycloneDX copy), then the shared
# severity-gate and the grype composite's vex-report.sh against results
# recorded with and without the statement (grype 0.122.1, 2026-12-06). The
# gate scores the highest CVSS, related NVD records included: 9.8 for
# GHSA-xqr8 and 7.5 for GHSA-248v-346w-9cwc, so at fail-on critical it passes
# only with the VEX applied. GHSA-6q48-6c7w-9gw2 (Critical, published later)
# was trimmed from both results so the statement alone decides the outcome.
# Needs jq and python3.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VEXPY="${HERE}/../../.github/actions/vex/vex.py"
GATE="${HERE}/../../.github/actions/severity-gate/gate.sh"
REPORT="${HERE}/../../.github/actions/grype/vex-report.sh"
FIX="${HERE}/fixtures"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
vexpy() { python3 -I "${VEXPY}" --statements "$1" --sbom "${FIX}/sbom.cyclonedx.json" --cyclonedx "${WORK}/cdx.json" 2> "${WORK}/stderr"; }

status=0; vexpy "${FIX}/vex" > "${WORK}/out" || status=$?
check "fixture statement passes and is in the SBOM" "$(tr '\n' ' ' < "${WORK}/out")${status}" "statement-count=1 stale-count=0 0"
check "CycloneDX copy points at the SBOM bom-ref" \
  "$(jq -r '.vulnerabilities[0] | "\(.id) \(.analysis.state) \(.analysis.justification) \(.affects[0].ref)"' "${WORK}/cdx.json")" \
  "CVE-2023-37920 not_affected protected_by_mitigating_control pkg:pypi/certifi@2022.12.7?package-id=fixture"
check "CycloneDX copy has one entry per ID with its Dependency-Track source" \
  "$(jq -r '[.vulnerabilities[] | "\(.id)/\(.source.name)"] | join(" ")' "${WORK}/cdx.json")" "CVE-2023-37920/NVD GHSA-xqr8-7jwr-rhp7/GITHUB"

mkdir -p "${WORK}/bad" "${WORK}/stale"
jq 'del(.statements[0].justification)' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/bad/x.json"
status=0; vexpy "${WORK}/bad" > /dev/null || status=$?
check "not_affected without a justification is rejected" "$(grep -c 'not_affected needs a justification' "${WORK}/stderr")/${status}" "1/1"
jq '.statements[0].products[0]["@id"] = "pkg:pypi/certifi@2023.7.22"' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/stale/x.json"
status=0; vexpy "${WORK}/stale" > "${WORK}/out" || status=$?
check "statement for a package not in the SBOM is stale (warning on stderr, stdout only outputs)" \
  "$(tr '\n' ' ' < "${WORK}/out")/$(grep -c '^::warning.*stale' "${WORK}/stderr")/${status}" "statement-count=1 stale-count=1 /1/0"

mkdir -p "${WORK}/just" "${WORK}/str" "${WORK}/sub" "${WORK}/fixed" "${WORK}/nover" "${WORK}/qual"
jq '.statements[0].products[0]["@id"] = "pkg:pypi/certifi@2022.12.7?arch=x86_64"' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/qual/x.json"
status=0; vexpy "${WORK}/qual" > "${WORK}/out" || status=$?
check "a qualifier the SBOM purl lacks makes the statement stale (grype would not apply it)" "$(grep stale-count "${WORK}/out")/${status}" "stale-count=1/0"
jq '.statements[0] |= (.status = "fixed" | del(.justification))' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/fixed/x.json"
status=0; vexpy "${WORK}/fixed" > /dev/null || status=$?
check "fixed without status_notes is rejected" "$(grep -c 'fixed needs status_notes' "${WORK}/stderr")/${status}" "1/1"
jq '.statements[0].products[0]["@id"] = "pkg:pypi/certifi"' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/nover/x.json"
status=0; vexpy "${WORK}/nover" > /dev/null || status=$?
check "a product without a version is rejected" "$(grep -c 'has no version' "${WORK}/stderr")/${status}" "1/1"
jq '.statements[0] |= (.status = "fixed" | .justification = "made_up")' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/just/x.json"
status=0; vexpy "${WORK}/just" > /dev/null || status=$?
check "an unknown justification is an error, not a traceback" "$(grep -c "justification 'made_up'" "${WORK}/stderr")/$(grep -c Traceback "${WORK}/stderr")/${status}" "1/0/1"
jq '.statements[0].products = ["pkg:pypi/certifi@2022.12.7"]' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/str/x.json"
status=0; vexpy "${WORK}/str" > /dev/null || status=$?
check "a string product is an error, not a traceback" "$(grep -c 'every product needs an @id' "${WORK}/stderr")/$(grep -c Traceback "${WORK}/stderr")/${status}" "1/0/1"
jq '.statements[0].products = [{"@id": "pkg:github/acme/app@v1", "subcomponents": [{"@id": "pkg:pypi/certifi@2022.12.7"}]}]' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/sub/x.json"
status=0; vexpy "${WORK}/sub" > "${WORK}/out" || status=$?
check "a subcomponent statement warns and is stale" "$(grep -c 'grype ignores subcomponents' "${WORK}/stderr")/$(grep stale-count "${WORK}/out")/${status}" "1/stale-count=1/0"

gate() { FINDINGS_FILE="$1" FORMAT=grype-json FAIL_ON=critical TOOL=grype GITHUB_OUTPUT="${WORK}/gate" GITHUB_STEP_SUMMARY=/dev/null bash "${GATE}" > /dev/null 2>&1; }
: > "${WORK}/gate"; status=0; gate "${FIX}/results/without-vex.json" || status=$?
check "without VEX the 9.8 match blocks" "$(grep max-severity "${WORK}/gate")/${status}" "max-severity=critical/1"
: > "${WORK}/gate"; status=0; gate "${FIX}/results/with-vex.json" || status=$?
check "with VEX grype drops that match and the gate passes" "$(grep max-severity "${WORK}/gate")/${status}" "max-severity=high/0"

# A Critical on another advisory still blocks next to the suppressed match.
jq --slurpfile w "${FIX}/results/without-vex.json" \
  '.matches += [$w[0].matches[] | select(.vulnerability.id == "GHSA-xqr8-7jwr-rhp7") | .vulnerability.id = "GHSA-test-crit-ical"]' \
  "${FIX}/results/with-vex.json" > "${WORK}/crit.json"
: > "${WORK}/gate"; status=0; gate "${WORK}/crit.json" || status=$?
check "an unrelated Critical still blocks with VEX applied" "$(grep max-severity "${WORK}/gate")/${status}" "max-severity=critical/1"

report() { RESULTS="$1" VEX="$2" GITHUB_OUTPUT="${WORK}/report" GITHUB_STEP_SUMMARY=/dev/null bash "${REPORT}" > "${WORK}/log" 2>&1; }
: > "${WORK}/report"; status=0; report "${FIX}/results/with-vex.json" "${FIX}/vex/CVE-2023-37920.json" || status=$?
check "vex-report lists the suppressed match" \
  "$(tr '\n' ' ' < "${WORK}/report")/$(grep -c '::notice title=grype::GHSA-xqr8-7jwr-rhp7 High certifi 2022.12.7: not_affected per VEX' "${WORK}/log")/${status}" \
  "vex-suppressed-count=1 vex-stale-count=0 /1/0"
jq '.statements[0].vulnerability = {"name": "CVE-2099-0001"}' "${FIX}/vex/CVE-2023-37920.json" > "${WORK}/stale.json"
: > "${WORK}/report"; status=0; report "${FIX}/results/with-vex.json" "${WORK}/stale.json" || status=$?
check "a statement grype no longer reports is stale" "$(grep stale "${WORK}/report")/$(grep -c '::warning.*CVE-2099-0001' "${WORK}/log")/${status}" "vex-stale-count=1/1/0"
jq '.ignoredMatches[0].appliedIgnoreRules[0]["vex-status"] = "fixed"' "${FIX}/results/with-vex.json" > "${WORK}/fixed.json"
: > "${WORK}/report"; report "${WORK}/fixed.json" "${FIX}/vex/CVE-2023-37920.json" || true
check "a fixed statement is reported as fixed" "$(grep -c 'certifi 2022.12.7: fixed per VEX' "${WORK}/log")" "1"
: > "${WORK}/report"; status=0; report "${FIX}/results/without-vex.json" "${FIX}/vex/CVE-2023-37920.json" || status=$?
check "a statement grype did not apply is flagged" "$(grep stale "${WORK}/report")/$(grep -c '::warning.*CVE-2023-37920 was not applied' "${WORK}/log")/${status}" "vex-stale-count=1/1/0"
jq '.ignoredMatches[0].artifact.name = "evil%0A::error::x"' "${FIX}/results/with-vex.json" > "${WORK}/inj.json"
: > "${WORK}/report"; status=0; report "${WORK}/inj.json" "${FIX}/vex/CVE-2023-37920.json" || status=$?
check "package names are escaped in annotations" "$(grep -c '^::error' "${WORK}/log")/$(grep -c 'evil%250A' "${WORK}/log")" "0/1"

exit "${fail}"
