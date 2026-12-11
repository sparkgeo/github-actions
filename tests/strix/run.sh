#!/usr/bin/env bash
# Strix composite (issue #188): report.py over a recorded run (fixtures/run:
# one confirmed critical, a medium without high confidence, a low without
# recorded traffic) and issue.sh against the fake gh of tests/dast-scheduled
# (open once, then update; comment only on a new finding). The composite
# itself runs end to end in ci-ai.yml with fake_strix.py.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="${HERE}/../../.github/actions/strix"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
T=http://localhost:8095

report() {
  rm -rf "${WORK}/out"; status=0
  STRIX_REDACT=$'fixture-password-not-a-secret\nmock-key-not-a-secret' \
    python3 -I "${DIR}/report.py" --run-dir "${1}" --out-dir "${WORK}/out" --target "${T}" --fail-on-severity "${2}" > "${WORK}/res" 2> "${WORK}/err" || status=$?
}
res() { tr '\n' ' ' < "${WORK}/res" | sed 's/ $//'; }

report "${HERE}/fixtures/run" critical
check "counts: 3 findings, 1 confirmed, 1 blocking at critical" "$(res)/${status}" \
  "total=3 confirmed=1 informational=2 blocking=1 status=completed/0"
check "only the critical with high confidence, a PoC and recorded traffic is confirmed" \
  "$(jq -r '[.[] | select(.confirmed) | .id] | join(",")' "${WORK}/out/findings.json")" "vuln-0001"
check "run.json, strix.log and .state are not copied" \
  "$(find "${WORK}/out" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tr '\n' ' ')" \
  "findings.json penetration_test_report.md strix.sarif summary.md vulnerabilities vulnerabilities.csv vulnerabilities.json "
check "the test password is redacted in the copied reports" \
  "$(grep -rl 'fixture-password-not-a-secret' "${WORK}/out" | wc -l)/$(grep -c '\[redacted\]' "${WORK}/out/vulnerabilities/vuln-0003.md")" "0/1"
check "SARIF: error for the confirmed critical, note for the rest" \
  "$(jq -r '[.runs[0].results[].level] | join(",")' "${WORK}/out/strix.sarif")" "error,note,note"
check "SARIF: security-severity only on the confirmed finding" \
  "$(jq -r '[.runs[0].results[] | .properties["security-severity"] // "-"] | join(",")' "${WORK}/out/strix.sarif")" "9.8,-,-"
check "SARIF: unconfirmed findings are tagged ai-informational" \
  "$(jq '[.runs[0].results[] | select(.properties.tags | index("ai-informational"))] | length' "${WORK}/out/strix.sarif")" "2"
check "SARIF: one rule per CWE, the key for a finding without one" \
  "$(jq -r '[.runs[0].results[].ruleId] | map(sub("strix/[0-9a-f]{16}"; "strix/KEY")) | join(",")' "${WORK}/out/strix.sarif")" \
  "strix/CWE-89,strix/CWE-79,strix/KEY"
check "SARIF: a URL finding is located at its endpoint" \
  "$(jq -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' "${WORK}/out/strix.sarif")" "${T}/api/items"
check "summary: model text is in code spans, with no backtick or pipe of its own" \
  "$(grep -c 'Reflected XSS in  q    search <img' "${WORK}/out/summary.md")/$(grep -c '`Reflected XSS' "${WORK}/out/summary.md")" "1/1"
first="$(jq -r '.[0].key' "${WORK}/out/findings.json")"

# Escaped and encoded copies of a secret, and the key, are redacted too.
cp -R "${HERE}/fixtures/run" "${WORK}/esc"
python3 -I - "${WORK}/esc" <<'PY'
import json, sys, urllib.parse
d = sys.argv[1]
secret = 'p"w/d+x&y'
v = json.load(open(f"{d}/vulnerabilities.json"))
v[2]["evidence"] = f"login with {secret} then {urllib.parse.quote(secret, safe='')} and {urllib.parse.quote_plus(secret)}; key mock-key-not-a-secret"
json.dump(v, open(f"{d}/vulnerabilities.json", "w"))
open(f"{d}/vulnerabilities/vuln-0003.md", "a").write("\npassword p&quot;w/d+x&amp;y\n")
PY
rm -rf "${WORK}/out"
STRIX_REDACT=$'p"w/d+x&y\nmock-key-not-a-secret' python3 -I "${DIR}/report.py" --run-dir "${WORK}/esc" --out-dir "${WORK}/out" --target "${T}" --fail-on-severity critical > /dev/null
check "JSON-escaped, URL-encoded and HTML-escaped secrets and the key are redacted" \
  "$(grep -rlE 'p\\"w/d|p%22w|p&quot;w|mock-key-not-a-secret' "${WORK}/out" | wc -l | tr -d ' ')/$(grep -o '\[redacted\]' "${WORK}/out/vulnerabilities.json" | wc -l | tr -d ' ')" "0/4"
# Symlinks in the run directory are not followed into the artefact.
printf 'runner secret\n' > "${WORK}/outside.txt"
ln -s "${WORK}/outside.txt" "${WORK}/esc/vulnerabilities/vuln-0009.md"
ln -s "${WORK}/outside.txt" "${WORK}/esc/vulnerabilities.csv.tmp" && rm "${WORK}/esc/vulnerabilities.csv" && mv "${WORK}/esc/vulnerabilities.csv.tmp" "${WORK}/esc/vulnerabilities.csv"
rm -rf "${WORK}/out"
python3 -I "${DIR}/report.py" --run-dir "${WORK}/esc" --out-dir "${WORK}/out" --target "${T}" --fail-on-severity critical > /dev/null
check "symlinked files are left out" "$(grep -rl 'runner secret' "${WORK}/out" | wc -l | tr -d ' ')/$([ -e "${WORK}/out/vulnerabilities.csv" ] && echo kept || echo dropped)" "0/dropped"
# The model words the title afresh each run; the key does not follow it.
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); v[0]["title"]="Union-based SQLi on /api/items"; json.dump(v, open(sys.argv[2], "w"))' \
  "${HERE}/fixtures/run/vulnerabilities.json" "${WORK}/retitled.json"
mkdir -p "${WORK}/retitled" && cp "${WORK}/retitled.json" "${WORK}/retitled/vulnerabilities.json"
report "${WORK}/retitled" critical
check "a reworded title keeps the key" "$(jq -r '.[0].key' "${WORK}/out/findings.json")" "${first}"

report "${HERE}/fixtures/run" high
check "fail-on high still counts only the confirmed critical" "$(sed -n 's/^blocking=//p' "${WORK}/res")" "1"
report "${HERE}/fixtures/run" none
check "fail-on none blocks nothing" "$(sed -n 's/^blocking=//p' "${WORK}/res")" "0"
report "${HERE}/fixtures/run" critical
check "keys are stable across runs" "$(jq -r '.[0].key' "${WORK}/out/findings.json")" "${first}"

mkdir -p "${WORK}/empty"
printf '{"status": "stopped"}' > "${WORK}/empty/run.json"
report "${WORK}/empty" critical
check "no vulnerabilities.json: no findings, the status is reported" "$(res)/${status}" \
  "total=0 confirmed=0 informational=0 blocking=0 status=stopped/0"
mkdir -p "${WORK}/bad"
printf '{"not": "a list"}' > "${WORK}/bad/vulnerabilities.json"
report "${WORK}/bad" critical
check "a vulnerabilities.json that is not a list fails with 2" "${status}/$(grep -c 'is not a list' "${WORK}/err")" "2/1"
report "${WORK}/missing" critical
check "a missing run directory fails with 2" "${status}" "2"
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); v[0]["severity"]="extreme"; json.dump(v, open(sys.argv[2], "w"))' \
  "${HERE}/fixtures/run/vulnerabilities.json" "${WORK}/odd.json"
mkdir -p "${WORK}/odd" && cp "${WORK}/odd.json" "${WORK}/odd/vulnerabilities.json"
report "${WORK}/odd" critical
check "an unknown severity counts as critical" "$(sed -n 's/^blocking=//p' "${WORK}/res")/$(jq -r '.[0].severity' "${WORK}/out/findings.json")" "1/unknown"

# issue.sh against the fake gh.
report "${HERE}/fixtures/run" critical
cp "${WORK}/out/findings.json" "${WORK}/findings.json"
export PATH="${HERE}/../dast-scheduled/fake-gh:${PATH}" FAKE_GH_STATE="${WORK}/state.json" FAKE_GH_LOG="${WORK}/log"
export REPO=sparkgeo/example TARGET="${T}" RUN_URL=https://example.invalid/run/1 ARTIFACT=dast-strix GH_TOKEN=x
issue() { : > "${FAKE_GH_LOG}"; FINDINGS="${1}" bash "${DIR}/issue.sh" > /dev/null; }
echo '[]' > "${FAKE_GH_STATE}"
issue "${WORK}/findings.json"
check "first run opens one issue with the SLA label of the confirmed critical" \
  "$(grep '^create' "${FAKE_GH_LOG}")" "create DAST Strix: localhost:8095 [dast-strix,security-finding,sla:critical]"
body="$(jq -r '.[0].body' "${FAKE_GH_STATE}")"
check "the body splits confirmed and ai-informational findings" \
  "$(grep -c '^| critical | `SQL injection' <<< "${body}")/$(sed -n '/### AI-informational/,$p' <<< "${body}" | grep -c '^| \(medium\|low\) |')" "1/2"
check "the body carries no raw model markup" "$(grep -c '<img src=x' <<< "${body}" | tr -d ' ')/$(grep -c '`<img' <<< "${body}" || true)" "1/0"
issue "${WORK}/findings.json"
check "a rerun with the same findings edits without a comment" "$(tr '\n' ' ' < "${FAKE_GH_LOG}" | grep -o 'edit 1\|comment 1' | tr '\n' ' ')" "edit 1 "
jq 'map(select(.confirmed | not))' "${WORK}/findings.json" > "${WORK}/info.json"
echo '[]' > "${FAKE_GH_STATE}"
issue "${WORK}/info.json"
check "only unconfirmed findings: ai-informational, no SLA label" \
  "$(grep '^create' "${FAKE_GH_LOG}")" "create DAST Strix: localhost:8095 [dast-strix,ai-informational]"
issue "${WORK}/findings.json"
check "a confirmed finding moves the labels from ai-informational to its SLA" "$(grep '^edit' "${FAKE_GH_LOG}")" \
  "edit 1 +[dast-strix,security-finding,sla:critical] -[ai-informational]"
check "a new finding on the open issue comments with its key" "$(grep -c "^comment 1 New Strix findings.*${first}" "${FAKE_GH_LOG}")" "1"
echo '[]' > "${FAKE_GH_STATE}"
echo '[]' > "${WORK}/none.json"
issue "${WORK}/none.json"
check "no findings and no open issue: nothing is filed" "$(wc -l < "${FAKE_GH_LOG}" | tr -d ' ')" "0"
FAKE_GH_PRIVATE=false issue "${WORK}/findings.json"
check "a public repository gets no issue" "$(wc -l < "${FAKE_GH_LOG}" | tr -d ' ')" "0"

exit "${fail}"
