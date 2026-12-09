#!/usr/bin/env bash
# nuclei gate (issue #66) on a JSON export: exposed-gitmodules (high, recorded
# with nuclei 3.11.1 and nuclei-templates 10.5.0 against fixtures/site) plus
# one medium and one info finding added by hand. Needs python3.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="${HERE}/../../.github/actions/nuclei/gate.py"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
gate() { status=0; python3 -I "${GATE}" --results "$1" --fail-on-severity "$2" > "${WORK}/out" 2> "${WORK}/err" || status=$?; }
blocking() { grep '^blocking-count=' "${WORK}/out" | cut -d= -f2; }

gate "${HERE}/fixtures/nuclei-results.json" high
check "fail-on-severity high: the exposed .gitmodules blocks" "$(blocking)/${status}/$(grep -c '^::error title=nuclei high exposed-gitmodules::' "${WORK}/err")" "1/1/1"
gate "${HERE}/fixtures/nuclei-results.json" medium
check "fail-on-severity medium adds the medium finding" "$(blocking)/${status}" "2/1"
gate "${HERE}/fixtures/nuclei-results.json" low
check "fail-on-severity low blocks high and medium; info never blocks" "$(blocking)/${status}" "2/1"
gate "${HERE}/fixtures/nuclei-results.json" critical
check "fail-on-severity critical: nothing blocks, all reported" "$(blocking)/${status}/$(grep -c '^::warning' "${WORK}/err")" "0/0/3"
gate "${HERE}/fixtures/nuclei-results.json" none
check "fail-on-severity none reports only" "$(blocking)/${status}" "0/0"
gate "${WORK}/missing.json" high
check "a missing export fails (nuclei always writes one)" "$(grep -c 'cannot read the nuclei export' "${WORK}/err")/${status}" "1/1"

echo 'not json' > "${WORK}/broken.json"
gate "${WORK}/broken.json" high
check "an unreadable export fails with an error, not a traceback" "$(grep -c 'cannot read the nuclei export' "${WORK}/err")/$(grep -c Traceback "${WORK}/err")/${status}" "1/0/1"
echo '{"template-id": "x"}' > "${WORK}/object.json"
gate "${WORK}/object.json" high
check "an export that is not a list fails" "$(grep -c 'not a JSON list' "${WORK}/err")/${status}" "1/1"
printf '%s' '[{"template-id": "t,1", "info": {"name": "n\n::error::forged | cell", "severity": "high"}, "matched-at": "http://x/a|b"}]' > "${WORK}/inject.json"
GITHUB_STEP_SUMMARY="${WORK}/summary" gate "${WORK}/inject.json" high
check "finding text is escaped in workflow commands" "$(grep -c '^::error::forged' "${WORK}/err")/$(grep -c 'n%0A::error::forged' "${WORK}/err")/$(grep -c 'title=nuclei high t%2C1::' "${WORK}/err")" "0/1/1"
check "finding text is escaped in the summary table" "$(grep -c 'forged \\| cell | http://x/a\\|b |' "${WORK}/summary")" "1"

echo '[]' > "${WORK}/emptylist.json"; : > "${WORK}/empty.json"
gate "${WORK}/emptylist.json" low; a="$(blocking)/${status}"
gate "${WORK}/empty.json" low
check "an empty list or an empty file has no findings" "${a}/$(blocking)/${status}" "0/0/0/0"
printf '%s' '[{"template-id": "c", "info": {"severity": "Critical"}}, {"template-id": "u", "info": {"severity": "unknown"}}, {"template-id": "n", "info": {}}]' > "${WORK}/sev.json"
gate "${WORK}/sev.json" critical
check "a Critical finding blocks at critical (case-insensitive)" "$(blocking)/${status}/$(grep '^critical-count=' "${WORK}/out" | cut -d= -f2)" "1/1/1"
gate "${WORK}/sev.json" low
check "unknown and missing severities count as info and never block" "$(blocking)/$(grep '^info-count=' "${WORK}/out" | cut -d= -f2)" "1/2"

exit "${fail}"
