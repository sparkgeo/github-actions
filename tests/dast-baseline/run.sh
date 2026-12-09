#!/usr/bin/env bash
# ZAP baseline gate (issue #65) against a report recorded with ZAP 2.17.0 on
# fixtures/site (served with no security headers): 3 Medium, 6 Low and 2
# Informational alerts. Checks fail-on levels and the rules file
# (IGNORE 10036, WARN 10202, FAIL 10021). Needs python3.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="${HERE}/../../.github/actions/zap-baseline/gate.py"
FIX="${HERE}/fixtures"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
gate() { status=0; python3 -I "${GATE}" --report "${FIX}/zap-report.json" "$@" > "${WORK}/out" 2> "${WORK}/err" || status=$?; }
count() { grep "^$1-count=" "${WORK}/out" | cut -d= -f2; }

GITHUB_STEP_SUMMARY="${WORK}/summary" gate --fail-on-severity high
check "fail-on-severity high: nothing blocks" "$(count high)/$(count medium)/$(count low)/$(count info)/$(count blocking)/${status}" "0/3/6/2/0/0"
check "job summary lists the alerts and totals" "$(grep -c '^| Medium | Content Security Policy' "${WORK}/summary")/$(grep -c '0 blocking.' "${WORK}/summary")" "1/1"
check "Medium and Low alerts are warnings" "$(grep -c '^::warning title=ZAP baseline::' "${WORK}/err")" "9"
gate --fail-on-severity medium
check "fail-on-severity medium: the 3 Medium alerts block" "$(count blocking)/${status}" "3/1"
gate --fail-on-severity low
check "fail-on-severity low: every Medium and Low alert blocks" "$(count blocking)/${status}" "9/1"
gate --fail-on-severity none
check "fail-on-severity none reports only" "$(count blocking)/${status}" "0/0"

gate --fail-on-severity medium --rules "${FIX}/rules.tsv"
check "rules: IGNORE drops 10036, WARN keeps 10202 from blocking, FAIL blocks 10021" \
  "$(count low)/$(count blocking)/${status}" "5/3/1"
check "the FAIL rule blocks even below fail-on" "$(grep -c '^::error title=ZAP baseline::X-Content-Type-Options Header Missing' "${WORK}/err")" "1"
gate --fail-on-severity high --rules "${FIX}/rules.tsv"
check "rules at fail-on-severity high: only the FAIL rule blocks" "$(count blocking)/${status}" "1/1"

# A High alert: the fixture has none, so add one to a copy.
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["site"][0]["alerts"].append({"pluginid": "40012", "name": "Cross Site Scripting (Reflected)", "riskcode": "3", "instances": [{"uri": "http://127.0.0.1:8080/?q=x"}]}); json.dump(r, open(sys.argv[2], "w"))' \
  "${FIX}/zap-report.json" "${WORK}/high.json"
highgate() { status=0; python3 -I "${GATE}" --report "${WORK}/high.json" "$@" > "${WORK}/out" 2> "${WORK}/err" || status=$?; }
highgate --fail-on-severity high
check "fail-on-severity high blocks a High alert" "$(count high)/$(count blocking)/${status}" "1/1/1"
highgate --fail-on-severity critical
check "fail-on-severity critical blocks on High like high" "$(count blocking)/${status}" "1/1"
highgate --fail-on-severity none
check "fail-on-severity none reports a High alert" "$(count high)/$(count blocking)/${status}" "1/0/0"
gate --fail-on-severity none --rules "${FIX}/rules.tsv"
check "a FAIL rule blocks even with none" "$(count blocking)/${status}" "1/1"
printf '# comment\n\n10038\tINFO\t(CSP set by the CDN)\n' > "${WORK}/info.tsv"
gate --fail-on-severity medium --rules "${WORK}/info.tsv"
check "INFO keeps a Medium alert from blocking; comments and blank lines are skipped" "$(count medium)/$(count blocking)" "3/2"
echo '{}' > "${WORK}/empty.json"
status=0; python3 -I "${GATE}" --report "${WORK}/empty.json" > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "a report with no sites passes with no alerts" "$(count blocking)/${status}" "0/0"

gate --fail-on-severity critical
check "fail-on-severity critical blocks on High only (none in the fixture)" "$(count blocking)/${status}" "0/0"

printf '10021\tBLOCK\t(typo)\n' > "${WORK}/bad.tsv"
gate --fail-on-severity high --rules "${WORK}/bad.tsv"
check "an unknown rule level is rejected" "$(grep -c 'rule level must be' "${WORK}/err")/${status}" "1/1"
printf '10021 FAIL (spaces, not tabs)\n' > "${WORK}/bad.tsv"
gate --fail-on-severity high --rules "${WORK}/bad.tsv"
check "a line without tabs is rejected, not skipped" "$(grep -c 'three tab-separated fields' "${WORK}/err")/${status}" "1/1"
status=0; python3 -I "${GATE}" --rules "${WORK}/bad.tsv" > /dev/null 2> "${WORK}/err" || status=$?
check "the rules file can be checked alone, before the scan" "$(grep -c 'three tab-separated fields' "${WORK}/err")/${status}" "1/1"
status=0; python3 -I "${GATE}" --rules "${FIX}/rules.tsv" > /dev/null 2>&1 || status=$?
check "a valid rules file passes the check" "${status}" "0"
printf '10021\tPASS\t(accepted risk)\n' > "${WORK}/pass.tsv"
gate --fail-on-severity medium --rules "${WORK}/pass.tsv"
check "PASS reports without blocking" "$(count blocking)/$(grep -c 'X-Content-Type-Options' "${WORK}/err")" "3/1"
printf '*\tOUTOFSCOPE\t.*\n' > "${WORK}/scope.tsv"
gate --fail-on-severity low --rules "${WORK}/scope.tsv"
check "OUTOFSCOPE for every URL drops every alert with URLs" "$(count medium)/$(count low)/$(count blocking)" "0/0/0"
printf '10021\tOUTOFSCOPE\thttp://127\\.0\\.0\\.1:8080/about\\.html\n' > "${WORK}/scope.tsv"
gate --fail-on-severity low --rules "${WORK}/scope.tsv"
check "OUTOFSCOPE for one URL keeps the alert on the other URLs" "$(grep -c 'X-Content-Type-Options Header Missing (Low, plugin 10021) on 1 URL' "${WORK}/err")" "1"
printf '1\tWARN\t(x)\n' > "${WORK}/one.tsv"
# shellcheck disable=SC2028  # the \n is a JSON escape, meant literally
echo '{"site": [{"@name": "x", "alerts": [{"pluginid": "1", "name": "a\n::error::forged | cell", "riskcode": "1", "instances": [{"uri": "http://x/"}]}]}]}' > "${WORK}/inject.json"
python3 -I "${GATE}" --report "${WORK}/inject.json" --rules "${WORK}/one.tsv" > /dev/null 2> "${WORK}/err"
check "alert text is escaped in workflow commands" "$(grep -c '^::error::forged' "${WORK}/err")/$(grep -c 'a%0A::error::forged' "${WORK}/err")" "0/1"
echo 'not json' > "${WORK}/broken.json"
status=0; python3 -I "${GATE}" --report "${WORK}/broken.json" > /dev/null 2> "${WORK}/err" || status=$?
check "an unreadable report fails with an error, not a traceback" "$(grep -c 'cannot read the ZAP report' "${WORK}/err")/$(grep -c Traceback "${WORK}/err")/${status}" "1/0/1"

gate --fail-on-severity low --target http://127.0.0.1:8080/about.html
check "--target counts only URLs under the target" "$(grep -c 'X-Content-Type-Options Header Missing (Low, plugin 10021) on 1 URL' "${WORK}/err")/$(count medium)" "1/2"
gate --fail-on-severity low --target http://other.example/
check "--target on another host drops every alert with URLs" "$(count medium)/$(count low)/$(count blocking)" "0/0/0"
python3 -I "${GATE}" --report "${FIX}/zap-report.json" --title 'ZAP API scan' > /dev/null 2> "${WORK}/err" || true
check "--title names the annotations" "$(grep -c '^::warning title=ZAP API scan::' "${WORK}/err")" "$(grep -c '^::warning' "${WORK}/err")"

exit "${fail}"
