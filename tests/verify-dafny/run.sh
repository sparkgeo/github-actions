#!/usr/bin/env bash
# Checks the Dafny composite's script: the verify report on a real failing
# proof and on a recorded time-out, the drift check (a changed byte, a
# missing generated file, an extra committed file that is allowed) against
# the example's committed output, and the brief and gate. Needs dafny on PATH
# (the composite puts it there), python3 and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
export GITHUB_WORKSPACE="${ROOT}"  # the scripts read only inside the workspace and temp, as in the action
PY="${ROOT}/.github/actions/dafny/dafny.py"
FIX="${HERE}/fixtures"
EXAMPLE="${ROOT}/docs/examples/verify/dafny/compiled"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
command -v dafny >/dev/null || { echo "FAIL: dafny not on PATH" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }

echo "== report: a false postcondition fails with its location"
A="${TMP}/bad"; mkdir -p "${A}"
cp "${FIX}/bad.dfy.txt" "${A}/bad.dfy"
cd "${A}"
set +e
dafny verify --verification-time-limit 60 bad.dfy > "${A}/dafny.txt" 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "dafny verify passed a false postcondition"
python3 -I "${PY}" report --log "${A}/dafny.txt" --rc "${rc}" --output "${A}/dafny.json" > "${A}/report.log"
[ "$(j "${A}/dafny.json" '[.errors, .timeouts, (.failures | length)] | join(",")')" = "1,0,1" ] || fail "counts: $(cat "${A}/dafny.json")"
[ "$(j "${A}/dafny.json" '.failures[0] | .file + ":" + (.line|tostring) + ":" + .kind')" = "bad.dfy:8:error" ] || fail "location: $(j "${A}/dafny.json" '.failures[0]')"
grep -q '^::error file=bad.dfy,line=8,col=' "${A}/report.log" || fail "annotation: $(head -3 "${A}/report.log")"

echo "== report: a recorded time-out is a failure of kind timeout"
B="${TMP}/to"; mkdir -p "${B}"
python3 -I "${PY}" report --log "${FIX}/timeout.txt" --rc 4 --output "${B}/dafny.json" > /dev/null
[ "$(j "${B}/dafny.json" '[.verified, .errors, .timeouts, .failures[0].kind] | join(",")')" = "8,0,1,timeout" ] || fail "timeout: $(cat "${B}/dafny.json")"

echo "== drift: identical tree is clean; extra committed files, .dtr and __pycache__ allowed"
C="${TMP}/drift"; mkdir -p "${C}"
cp -r "${EXAMPLE}/py" "${C}/gen"; cp -r "${EXAMPLE}/py" "${C}/com"
find "${C}/gen" -name 'test_*.py' -delete
find "${C}" -name __pycache__ -prune -exec rm -rf {} +
touch "${C}/gen/quadkey-py.dtr"; mkdir -p "${C}/gen/__pycache__"; echo x > "${C}/gen/__pycache__/a.pyc"
python3 -I "${PY}" drift --generated "${C}/gen" --committed "${C}/com" --target py --output "${C}/drift-py.json" > /dev/null
[ "$(j "${C}/drift-py.json" '[(.missing|length), (.changed|length)] | join(",")')" = "0,0" ] || fail "clean drift: $(cat "${C}/drift-py.json")"

rm -rf "${C}/gen/__pycache__" "${C}/gen/quadkey-py.dtr"
python3 -I "${PY}" drift --generated "${C}/gen" --committed "${C}/absent" --target py --output "${C}/drift-none.json" > /dev/null
[ "$(j "${C}/drift-none.json" '(.missing|length) == .generated_files and .generated_files > 0')" = "true" ] || fail "absent committed dir: $(cat "${C}/drift-none.json")"
rm "${C}/drift-none.json"
set +e; python3 -I "${PY}" drift --generated "${C}/nowhere" --committed "${C}/com" --target py --output "${C}/x.json" > /dev/null 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 2 ] && [ ! -e "${C}/x.json" ]; } || fail "an empty or missing generated tree must fail, not pass as clean"

echo "== drift: a changed byte and a missing generated file are reported"
printf '\n# edited by hand\n' >> "${C}/com/Quadkey.py"
rm "${C}/com/module_.py"
python3 -I "${PY}" drift --generated "${C}/gen" --committed "${C}/com" --target py --output "${C}/drift-py.json" > "${C}/drift.log"
[ "$(j "${C}/drift-py.json" '.changed | join(",")')" = "Quadkey.py" ] || fail "changed: $(cat "${C}/drift-py.json")"
[ "$(j "${C}/drift-py.json" '.missing | join(",")')" = "module_.py" ] || fail "missing"
grep -q '::error file=.*/com/Quadkey.py,title=dafny drift (py)::' "${C}/drift.log" || fail "drift annotation"

echo "== drift: a leftover generated file is stale; a hand-written extra is not"
S="${TMP}/stale"; cp -r "${C}/gen" "${S}-gen"; cp -r "${C}/gen" "${S}-com"
cp "${S}-com/Quadkey.py" "${S}-com/Removed.py"
printf 'import unittest\n' > "${S}-com/test_extra.py"
python3 -I "${PY}" drift --generated "${S}-gen" --committed "${S}-com" --target py --output "${S}.json" > /dev/null
[ "$(j "${S}.json" '[(.stale | join(",")), (.missing|length), (.changed|length)] | join(";")')" = "Removed.py;0;0" ] || fail "stale: $(cat "${S}.json")"

echo "== brief and gate: verification failure and drift both block"
cp "${A}/dafny.json" "${C}/dafny.json"
echo 'dafny translate py --no-verify --output <out>/quadkey --include-runtime verified/' > "${C}/commands.txt"
set +e
GITHUB_OUTPUT="${C}/out.txt" python3 -I "${PY}" brief --art "${C}" --gate > "${C}/brief.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 1 ] || fail "gate rc ${rc}"
grep -q 'FAIL: Dafny verification failed: 1 error(s), 0 time out(s)' "${C}/brief.log" || fail "verify gate: $(cat "${C}/brief.log")"
grep -q 'FAIL: py compiled output in .* is out of date (1 missing, 1 different, 0 stale)' "${C}/brief.log" || fail "drift gate"
grep -q '^| py | ' "${C}/verify-brief.md" || fail "drift table"
grep -q '^dafny translate py --no-verify' "${C}/verify-brief.md" || fail "the brief must carry the translation command"
[ "$(j "${C}/summary.json" '[.tool, .dafny != 0, .dafny_drift, .dafny_timeouts] | join(",")')" = "dafny,true,2,0" ] || fail "summary.json: $(cat "${C}/summary.json")"
[ "$(j "${C}/summary.json" '[has("counterexamples"), has("unverified"), has("bare_high_risk"), has("gate")] | any')" = "false" ] || fail "summary.json carries fields it does not own"
[ "$(head -n 1 "${C}/verify-brief.md")" = "<!-- verify-dafny -->" ] || fail "brief marker"
[ "$(j "${C}/gate.json" '.fail | length')" = "2" ] || fail "gate.json: $(cat "${C}/gate.json")"
grep -q '^blocking=2$' "${C}/out.txt" || fail "outputs"

echo "== brief: a proven, drift-free run passes; without --gate a failing one exits 0"
P="${TMP}/pass"; mkdir -p "${P}"
printf '{"rc": 0, "verified": 9, "errors": 0, "timeouts": 0, "failures": []}' > "${P}/dafny.json"
printf '{"target": "py", "committed": "c", "generated_files": 5, "missing": [], "changed": [], "stale": []}' > "${P}/drift-py.json"
GITHUB_OUTPUT="${P}/out.txt" python3 -I "${PY}" brief --art "${P}" --gate --expect-verify > /dev/null || fail "a clean run blocks"
{ grep -q '^blocking=0$' "${P}/out.txt" && grep -q '^dafny=0$' "${P}/out.txt"; } || fail "clean outputs: $(cat "${P}/out.txt")"
[ "$(j "${P}/gate.json" '.fail | length')" = "0" ] || fail "clean gate.json"
python3 -I "${PY}" brief --art "${C}" > /dev/null || fail "without --gate the brief must not exit non-zero"

echo "== brief: verify expected but dafny.json missing blocks; a build failure blocks"
V="${TMP}/noverify"; mkdir -p "${V}"
set +e; python3 -I "${PY}" brief --art "${V}" --gate --expect-verify > "${V}/brief.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q 'dafny verify did not finish' "${V}/brief.log"; } || fail "missing dafny.json must block: $(cat "${V}/brief.log")"
: > "${V}/verify-skipped"
python3 -I "${PY}" brief --art "${V}" --gate --expect-verify > /dev/null || fail "no .dfy files (verify-skipped) must not block"
echo "translation to go failed (see translate-go.txt)" > "${V}/build-error.txt"
set +e; python3 -I "${PY}" brief --art "${V}" --gate --expect-verify > "${V}/brief.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q 'translation did not finish: translation to go failed' "${V}/brief.log"; } || fail "build-error.txt must block"

echo "== brief: a truncated artefact blocks; nothing run passes"
E="${TMP}/trunc"; mkdir -p "${E}"; printf '{"rc": 0, ' > "${E}/dafny.json"
set +e; python3 -I "${PY}" brief --art "${E}" --gate > "${E}/brief.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) dafny.json' "${E}/brief.log"; } || fail "truncated dafny.json must block: $(cat "${E}/brief.log")"
F="${TMP}/none"; mkdir -p "${F}"
python3 -I "${PY}" brief --art "${F}" --gate > /dev/null || fail "an empty artefact dir passes"
grep -q 'Verification not run' "${F}/verify-brief.md" || fail "not-run brief"

echo "== annotations: a file name with ',' or ':' cannot break the command"
printf 'a,b:c.dfy(3,4): Error: a postcondition could not be proved\nDafny program verifier finished with 0 verified, 1 error\n' > "${E}/odd.txt"
python3 -I "${PY}" report --log "${E}/odd.txt" --rc 4 --output "${E}/odd.json" | grep -q '^::error file=a%2Cb%3Ac.dfy,line=3,col=4,' || fail "property escaping"

echo "all dafny checks passed"
