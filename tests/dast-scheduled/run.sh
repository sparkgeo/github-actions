#!/usr/bin/env bash
# Scheduled DAST (issue #68): the production guard, report.py over recorded
# ZAP and nuclei results, and issue.sh against a fake gh (open once, then
# update; comment only when a new High or Critical finding appears).
# Fixtures: ../dast-baseline/fixtures/zap-report.json (Medium and Low only),
# fixtures/zap-api.json (SQL Injection, High) and
# ../dast-nuclei/fixtures/nuclei-results.json (exposed-gitmodules, high).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="${HERE}/../../.github/actions/dast-report"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
PATTERN='(^|[.-])(prod|production|live)([.-]|$)|^www\.'
ALLOW='(^|[.-])(staging|stage|stg|dev|test|qa|uat|preview|sandbox)([.-]|$)|^localhost$|^127\.'

# Prints the exit status and which refusal fired, so a crash (status 1, no message) does not pass as a refusal.
guard() {
  status=0; python3 -I "${DIR}/guard.py" --target "$1" --pattern "${2-${PATTERN}}" --allow "${3-${ALLOW}}" ${ORIGIN:+--origin-only} > /dev/null 2> "${WORK}/gerr" || status=$?
  why=ok
  grep -q 'it matches production-pattern' "${WORK}/gerr" && why=prod
  grep -q 'does not match staging-pattern' "${WORK}/gerr" && why=allow
  grep -q 'must be an origin' "${WORK}/gerr" && why=path
  grep -q 'must be an http(s) URL with a host' "${WORK}/gerr" && why=url
  grep -q 'not a valid regular expression' "${WORK}/gerr" && why=regex
  echo "${status}/${why}"
}
check "staging host passes the guard" "$(guard https://staging.example.com/)" "0/ok"
check "localhost passes the guard" "$(guard http://127.0.0.1:8080/)" "0/ok"
check "prod host is refused" "$(guard https://api.prod.example.com/)" "1/prod"
check "production label is refused" "$(guard https://app-production.example.com)" "1/prod"
check "www host is refused" "$(guard https://www.example.com)" "1/prod"
check "a custom pattern is honoured" "$(guard https://maps.staging.example.com 'maps\.staging\.example\.com$')" "1/prod"
check "a non-http target is refused" "$(guard ftp://staging.example.com)" "1/url"
check "a URL with no host is refused" "$(guard http:///x)" "1/url"
check "an upper-case production host is refused" "$(guard https://API.PROD.example.com/)" "1/prod"
check "userinfo does not hide a prod host" "$(guard https://staging.example.com@prod.example.com/)" "1/prod"
check "a port does not hide a prod host" "$(guard https://prod.example.com:8443/)" "1/prod"
check "a trailing dot does not hide a prod host" "$(guard https://prod.example.com./)" "1/prod"
check "a prod label wins over a staging label" "$(guard https://staging.prod.example.com/)" "1/prod"
check "an apex host is not on the allowlist" "$(guard https://example.com/)" "1/allow"
check "a prd or prod1 host is not on the allowlist" "$(guard https://app-prd.example.com/)/$(guard https://prod1.example.com/)" "1/allow/1/allow"
check "an IP host other than loopback is not on the allowlist" "$(guard https://203.0.113.10/)" "1/allow"
check "a custom staging pattern admits its host" "$(guard https://qa-maps.example.net/ "${PATTERN}" '^qa-maps\.example\.net$')" "0/ok"
check "a full-scan target with a path is refused" "$(ORIGIN=1 guard https://apps.staging.example.com/staging/)" "1/path"
check "a full-scan target that is an origin passes" "$(ORIGIN=1 guard https://apps.staging.example.com/)" "0/ok"
check "a spec-url keeps its path" "$(guard https://apps.staging.example.com/openapi.json)" "0/ok"
check "an invalid pattern is refused" "$(guard https://staging.example.com '(')/$(guard https://staging.example.com "${PATTERN}" '(')" "1/regex/1/regex"
check "an empty pattern matches every host: fail closed" "$(guard https://staging.example.com '')" "1/prod"

T=http://127.0.0.1:8080
report() { status=0; python3 -I "${DIR}/report.py" --out "${WORK}/findings.json" --target "${T}" "$@" > "${WORK}/out" 2> "${WORK}/err" || status=$?; }
report --fail-on-severity high --zap "${HERE}/../dast-baseline/fixtures/zap-report.json" --zap "${HERE}/fixtures/zap-api.json" \
  --nuclei "${HERE}/../dast-nuclei/fixtures/nuclei-results.json"
check "two High findings block at fail-on-severity high" "$(grep blocking "${WORK}/out")/${status}/$(jq length "${WORK}/findings.json")" "blocking-count=2/1/2"
check "findings carry stable keys" "$(jq -r '[.[].key] | sort | join(" ")' "${WORK}/findings.json")" \
  "nuclei:exposed-gitmodules:/.gitmodules zap:40018:/api/items"
report --fail-on-severity critical --zap "${HERE}/fixtures/zap-api.json" --nuclei "${HERE}/../dast-nuclei/fixtures/nuclei-results.json"
check "critical blocks on ZAP High (no ZAP critical) but not on nuclei high" "$(grep blocking "${WORK}/out")/${status}" "blocking-count=1/1"
report --fail-on-severity medium --zap "${HERE}/../dast-baseline/fixtures/zap-report.json" --rules "${HERE}/../dast-baseline/fixtures/rules.tsv"
check "the ZAP rules file applies (FAIL blocks a Low, WARN does not block a Medium; one finding per URL)" "$(grep blocking "${WORK}/out")/${status}" "blocking-count=9/1"
report --fail-on-severity high --zap "${HERE}/../dast-baseline/fixtures/zap-report.json" --zap "${WORK}/missing.json"
check "a missing report fails with 2 (not findings): its scan did not finish" "${status}/$(grep -c 'cannot read the ZAP results' "${WORK}/err")" "2/1"
T=http://127.0.0.1:9999 report --fail-on-severity high --zap "${HERE}/fixtures/zap-api.json"
check "a report with nothing at the target fails with 2" "${status}/$(grep -c 'has no site at http://127.0.0.1:9999' "${WORK}/err")" "2/1"
: > "${WORK}/empty.json"
report --fail-on-severity high --nuclei "${WORK}/empty.json"
check "an empty nuclei export means no findings" "$(grep blocking "${WORK}/out")/${status}" "blocking-count=0/0"
printf '40018\tPASS\t(SQL Injection, accepted)\n' > "${WORK}/pass.tsv"
report --fail-on-severity high --zap "${HERE}/fixtures/zap-api.json" --rules "${WORK}/pass.tsv"
check "a PASS rule keeps a High out of the tracking list and the gate" "$(grep blocking "${WORK}/out")/$(jq length "${WORK}/findings.json")" "blocking-count=0/0"
report --fail-on-severity high --zap "${HERE}/../dast-baseline/fixtures/zap-report.json" --rules "${HERE}/../dast-baseline/fixtures/rules.tsv"
check "the FAIL-ruled Low is in the tracking list" "$(jq '[.[] | select(.id == "10021")] | length' "${WORK}/findings.json")" "2"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["site"][0]["alerts"][0]["instances"][0]["uri"]="http://127.0.0.1:8080/tiles/1,2,3"; json.dump(r, open(sys.argv[2], "w"))' "${HERE}/fixtures/zap-api.json" "${WORK}/comma.json"
report --fail-on-severity high --zap "${WORK}/comma.json"
check "a comma in a path is encoded in the key" "$(jq -r '.[0].key' "${WORK}/findings.json")" "zap:40018:/tiles/1%2C2%2C3"
report --fail-on-severity high --zap "${HERE}/fixtures/zap-api.json" --zap "${HERE}/fixtures/zap-api.json"
check "the same alert at the same URL from two scans counts once" "$(grep blocking "${WORK}/out")/$(jq length "${WORK}/findings.json")" "blocking-count=1/1"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); i=r["site"][0]["alerts"][0]["instances"]; i.append(dict(i[0], uri="http://127.0.0.1:8080/api/orders")); json.dump(r, open(sys.argv[2], "w"))' "${HERE}/fixtures/zap-api.json" "${WORK}/two.json"
report --fail-on-severity high --zap "${WORK}/two.json"
check "a second URL for a tracked rule is its own finding" "$(jq -r '[.[].key] | join(" ")' "${WORK}/findings.json")" "zap:40018:/api/items zap:40018:/api/orders"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["site"][0]["alerts"][0]["riskcode"]="x"; json.dump(r, open(sys.argv[2], "w"))' "${HERE}/fixtures/zap-api.json" "${WORK}/bad.json"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["site"].append({"@name": "http://other.example.test", "alerts": [{"pluginid": "40018", "riskcode": "3", "name": "SQL Injection", "instances": []}, {"pluginid": "40012", "riskcode": "3", "name": "XSS"}]}); json.dump(r, open(sys.argv[2], "w"))' "${HERE}/fixtures/zap-api.json" "${WORK}/othersite.json"
report --fail-on-severity high --zap "${WORK}/othersite.json"
check "a site-level alert on a non-target site does not count" "$(grep blocking "${WORK}/out")/$(jq -r '[.[].where] | join(" ")' "${WORK}/findings.json")" "blocking-count=1/http://127.0.0.1:8080/api/items?name=%27"
report --fail-on-severity high --zap "${WORK}/bad.json"
check "a malformed report fails with 2, not as findings" "${status}/$(grep -c 'cannot process the results' "${WORK}/err")" "2/1"
report --fail-on-severity none --nuclei "${HERE}/../dast-nuclei/fixtures/nuclei-results.json"
check "fail-on-severity none reports only" "$(grep blocking "${WORK}/out")/${status}/$(jq length "${WORK}/findings.json")" "blocking-count=0/0/1"
report --fail-on-severity none --zap "${HERE}/../dast-baseline/fixtures/zap-report.json" --rules "${HERE}/../dast-baseline/fixtures/rules.tsv"
check "a FAIL rule still blocks under none, as in the zap-baseline gate" "$(grep blocking "${WORK}/out")/${status}" "blocking-count=2/1"
jq '[.[0] | ."matched-at" = "http://other.example.test/.gitmodules"] + .' "${HERE}/../dast-nuclei/fixtures/nuclei-results.json" > "${WORK}/other.json"
report --fail-on-severity high --nuclei "${WORK}/other.json"
check "a nuclei finding on another host is dropped" "$(jq -r '[.[].where] | join(" ")' "${WORK}/findings.json")/$(grep blocking "${WORK}/out")" "http://127.0.0.1:8080/.gitmodules/blocking-count=1"
echo '{"not": "a list"}' > "${WORK}/dict.json"
report --fail-on-severity high --nuclei "${WORK}/dict.json"
check "a nuclei export that is not a list fails with 2" "${status}/$(grep -c 'is not a nuclei JSON export' "${WORK}/err")" "2/1"

echo '[]' > "${WORK}/issues.json"; : > "${WORK}/gh.log"
issue() { PATH="${HERE}/fake-gh:${PATH}" FAKE_GH_STATE="${WORK}/issues.json" FAKE_GH_LOG="${WORK}/gh.log" REPO=o/r \
  TARGET="${ISSUE_TARGET:-https://staging.example.com}" FINDINGS="$1" RUN_URL="https://example.invalid/run/$2" bash "${DIR}/issue.sh" > "${WORK}/iout"; }
echo '[]' > "${WORK}/none.json"
issue "${WORK}/none.json" 0
check "no findings and no issue: nothing written" "$(wc -l < "${WORK}/gh.log" | tr -d ' ')" "0"
report --fail-on-severity high --zap "${HERE}/fixtures/zap-api.json"
cp "${WORK}/findings.json" "${WORK}/run1.json"
FAKE_GH_PRIVATE=false issue "${WORK}/run1.json" 0
check "a public repo gets no issue, only a warning" "$(wc -l < "${WORK}/gh.log" | tr -d ' ')/$(grep -c 'is not private' "${WORK}/iout")" "0/1"
issue "${WORK}/run1.json" 1
check "first High finding opens one issue" "$(grep -c '^create DAST scheduled scan: staging.example.com \[dast-scheduled,security-finding,sla:high\]$' "${WORK}/gh.log")" "1"
check "the issue body keeps the finding keys" "$(jq -r '.[0].body' "${WORK}/issues.json" | grep -c '<!-- dast-keys: zap:40018:/api/items -->')" "1"
: > "${WORK}/gh.log"
issue "${WORK}/run1.json" 2
check "same findings next week: body updated, no comment" "$(grep -c '^edit 1' "${WORK}/gh.log")/$(grep -c '^comment' "${WORK}/gh.log" || true)" "1/0"
report --fail-on-severity high --zap "${HERE}/fixtures/zap-api.json" --nuclei "${HERE}/../dast-nuclei/fixtures/nuclei-results.json"
: > "${WORK}/gh.log"
issue "${WORK}/findings.json" 3
check "a new High finding comments and names it" "$(grep -c '^comment 1 .*nuclei:exposed-gitmodules' "${WORK}/gh.log")/$(grep -c '^create' "${WORK}/gh.log" || true)" "1/0"
check "the comment names only the new finding" "$(grep -c '^comment 1 .*zap:40018' "${WORK}/gh.log" || true)" "0"
: > "${WORK}/gh.log"
ISSUE_TARGET=https://other.example.com issue "${WORK}/run1.json" 4
ISSUE_TARGET=https://staging.example.com:8443 issue "${WORK}/run1.json" 4
check "another port on the same host gets its own issue" "$(grep -c '^create DAST scheduled scan: staging.example.com:8443 ' "${WORK}/gh.log")" "1"
check "another host gets its own issue" "$(grep -c '^create DAST scheduled scan: other.example.com ' "${WORK}/gh.log")/$(grep -c '^edit' "${WORK}/gh.log" || true)" "1/0"
issue "${WORK}/none.json" 5
check "no findings left: the body says so" "$(jq -r '.[0].body' "${WORK}/issues.json" | grep -c 'No High or Critical findings')" "1"
jq '.[0].name = "a | b\nc"' "${WORK}/run1.json" > "${WORK}/pipe.json"
issue "${WORK}/pipe.json" 6
check "a pipe or newline in a finding name stays in one table row" "$(jq -r '.[0].body' "${WORK}/issues.json" | grep -c '^| high | zap | a   b c | ')" "1"

# The guard is the only barrier before attack payloads: every scan job must need it.
WF="${HERE}/../../.github/workflows/dast-scheduled.yml"
jobs="$(grep -cE '^  [a-z-]+:$' "${WF}")"
check "every job but the guard needs it" "$(grep -cE '^    needs: (guard|\[guard, .*\])$' "${WF}")" "$((jobs - 1))"
check "the report runs only after the guard passed" "$(grep -c "^    if: \${{ !cancelled() && needs.guard.result == 'success' }}$" "${WF}")" "1"

exit "${fail}"
