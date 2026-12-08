#!/usr/bin/env bash
# Checks the verify-go composite's scripts: the fuzz-target AST check
# (fuzzcover.go: mapped exported functions with and without a Fuzz* caller,
# external test packages, rapid/quick detection), a real crasher found by the
# per-PR fuzz and its reproduction command, corpus hygiene, high-risk
# packages with no property, the gremlins score and the gate (go.py,
# summary.py). Needs go, python3 and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
ACT="${ROOT}/.github/actions/verify-go"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }
summary() {  # <art> [args]; sets rc
  set +e
  GITHUB_OUTPUT="$1/out.txt" python3 -I "${ACT}/summary.py" --art "$1" "${@:2}" > "$1/summary.log" 2>&1
  rc=$?
  set -e
}

M="${TMP}/mod"; A="${TMP}/art"
cp -r "${FIX}/mod" "${M}"; mkdir -p "${A}/status"
cd "${M}"

echo "== fuzzcover: mapped Uncovered has no Fuzz* caller; Covered fuzzed from an external test package; quick.Check detected"
printf 'geo\nauth\ncrash\n' > "${A}/pkgs.txt"
printf 'geo/geo.go\nauth/auth.go\n' > "${A}/mapped.txt"
go run "${ACT}/fuzzcover.go" -root . -pkgs "${A}/pkgs.txt" -mapped "${A}/mapped.txt" -out "${A}/fuzzcover.json"
[ "$(j "${A}/fuzzcover.json" '.[] | select(.dir=="geo") | .uncovered | join(",")')" = "Uncovered" ] || fail "geo uncovered: $(j "${A}/fuzzcover.json" '.[] | select(.dir=="geo")')"
[ "$(j "${A}/fuzzcover.json" '.[] | select(.dir=="geo") | [.functions[] | .name + ":" + (.mapped|tostring) + ":" + (.fuzzed_by|join("+"))] | join(" ")')" = "Helper:false: Contains:false: Covered:true:FuzzCovered Uncovered:true:" ] || fail "geo functions: $(j "${A}/fuzzcover.json" '.[] | select(.dir=="geo") | .functions')"
[ "$(j "${A}/fuzzcover.json" '.[] | select(.dir=="auth") | [.functions[] | .name + ":" + (.fuzzed_by|join("+"))] | join(" ")')" = "Allowed:FuzzAllowed Add:" ] || fail "f.Add must not cover auth.Add: $(j "${A}/fuzzcover.json" '.[] | select(.dir=="auth") | .functions')"
[ "$(j "${A}/fuzzcover.json" '.[] | select(.dir=="geo") | .property_files | join(",")')" = "geo/geo_test.go" ] || fail "quick.Check not detected"
[ "$(j "${A}/fuzzcover.json" '[.[] | .dir + "=" + (.fuzz_targets|join("+"))] | join(" ")')" = "auth=FuzzAllowed crash=FuzzParse geo=FuzzCovered" ] || fail "targets: $(j "${A}/fuzzcover.json" '[.[] | .fuzz_targets]')"

echo "== per-PR fuzz (fuzz.sh, as the action runs it): crash/ yields a crasher under testdata/fuzz/FuzzParse"
bash "${ACT}/fuzz.sh" "${A}" 10s > "${A}/fuzz.log"
{ [ "$(wc -l < "${A}/crashers.txt")" -eq 1 ] && grep -q '^crash/testdata/fuzz/FuzzParse/' "${A}/crashers.txt"; } \
  || fail "crashers: $(cat "${A}/crashers.txt"); fuzz output: $(cat "${A}/go-fuzz.txt")"
[ "$(sort "${A}/fuzz-status.txt" | awk '{print $1 ":" $3}' | paste -sd ' ')" = "auth:0 crash:1 geo:0" ] || fail "fuzz status: $(cat "${A}/fuzz-status.txt")"
S="${TMP}/budget"; mkdir -p "${S}"; cp "${A}/fuzzcover.json" "${S}/"
FUZZ_BUDGET=0 bash "${ACT}/fuzz.sh" "${S}" 10s > /dev/null
{ [ ! -s "${S}/fuzz-run.txt" ] && [ "$(wc -l < "${S}/fuzz-skipped.txt")" -eq 3 ]; } || fail "a spent budget must skip every target: $(cat "${S}/fuzz-skipped.txt")"
set +e; bash "${ACT}/fuzz.sh" "${S}" 1d > /dev/null 2>&1; rc=$?; set -e
[ "${rc}" -eq 2 ] || fail "fuzz-time 1d must be refused, rc ${rc}"

echo "== go.py: brief fields, crasher reproduction, high-risk auth with no property, corpus hygiene"
for t in vet staticcheck nilaway errcheck; do echo 0 > "${A}/status/${t}"; : > "${A}/go-${t}.txt"; done
echo 1 > "${A}/status/staticcheck"; printf 'geo/geo.go:15:1: SA4006 example\n' > "${A}/go-staticcheck.txt"
printf 'geo/geo.go\nauth/auth.go\ncrash/crash.go\n' > "${A}/changed-go.txt"
mkdir -p geo/testdata/fuzz/FuzzCovered
printf 'not a corpus file\n' > geo/testdata/fuzz/FuzzCovered/bad
printf 'geo/geo.go\ngeo/testdata/fuzz/FuzzNope/abc\ngeo/testdata/fuzz/FuzzCovered/bad\n' > "${A}/changed.txt"
python3 -I "${ACT}/go.py" --art "${A}" > "${A}/go.log"
[ "$(j "${A}/go.json" '[.vet, .staticcheck, .nilaway, .staticcheck_lines, .fuzz_targets, (.crashers|length), .property_files] | join(",")')" = "0,1,0,1,3,1,1" ] || fail "brief fields: $(cat "${A}/go.json")"
j "${A}/go.json" '.crasher_details[0].reproduce' | grep -qE "^go test -run='\^FuzzParse/[0-9a-f]+\\$' \./crash$" || fail "reproduce: $(j "${A}/go.json" '.crasher_details[0].reproduce')"
[ "$(j "${A}/go.json" '.high_risk_without_property | join(",")')" = "auth" ] || fail "auth without property: $(j "${A}/go.json" .high_risk_without_property)"
[ "$(j "${A}/go.json" '.uncovered | map(.name) | join(",")')" = "Uncovered" ] || fail "uncovered"
[ "$(j "${A}/go.json" '.hygiene | length')" = "2" ] || fail "hygiene: $(j "${A}/go.json" .hygiene)"
j "${A}/go.json" '.hygiene[0]' | grep -q 'no Fuzz target FuzzNope in package geo' || fail "hygiene target"
j "${A}/go.json" '.hygiene[1]' | grep -q 'not a go test fuzz v1 corpus file' || fail "hygiene header"
echo '{"files": {"other/geo/geo.go": {"mapped": true, "risk": "high"}}}' > "${A}/map-other.json"
cp "${A}/go.json" "${A}/go.json.keep"
python3 -I "${ACT}/go.py" --art "${A}" --map "${A}/map-other.json" > /dev/null
j "${A}/go.json" '.high_risk_packages | index("geo")' | grep -qx null || fail "another package's map entry must not match by suffix"
python3 -I "${ACT}/go.py" --art "${A}" --map "${A}/map-other.json" --prefix other/ > /dev/null
j "${A}/go.json" '.high_risk_packages | index("geo")' | grep -qvx null || fail "prefix + path must match the map key"
mv "${A}/go.json.keep" "${A}/go.json"

echo "== gate: crasher and uncovered block at baseline; staticcheck, property, hygiene advisory until standard"
summary "${A}" --gate
[ "${rc}" -eq 1 ] || fail "baseline must block: $(cat "${A}/summary.log")"
grep -q 'FAIL: 1 Go fuzz crasher(s): a concrete failing input exists' "${A}/summary.log" || fail "crasher gate"
grep -q 'FAIL: 1 exported function(s) on mapped paths with no Fuzz\* target' "${A}/summary.log" || fail "uncovered gate"
grep -q 'warn: staticcheck reported 1 finding(s) in changed packages' "${A}/summary.log" || fail "staticcheck advisory"
grep -q 'warn: 1 high-risk package(s) with no rapid/quick property' "${A}/summary.log" || fail "property advisory"
grep -q 'warn: 2 corpus-hygiene violation(s) under testdata/fuzz' "${A}/summary.log" || fail "hygiene advisory"
grep -q "^| \`crash/testdata/fuzz/FuzzParse/" "${A}/verify-brief.md" || fail "crasher row in brief"
[ "$(j "${A}/summary.json" '[.tool, .go_vet, .go_crashers, .go_fuzz_targets, .go_uncovered] | join(",")')" = "go,0,1,3,1" ] || fail "summary.json: $(cat "${A}/summary.json")"
[ "$(j "${A}/summary.json" '[has("counterexamples"), has("bare_high_risk"), has("gate"), has("tier")] | any')" = "false" ] || fail "summary.json carries fields it does not own"
[ "$(head -n 1 "${A}/verify-brief.md")" = "<!-- verify-go -->" ] || fail "brief marker"
[ "$(j "${A}/gate.json" '.tier')" = "baseline" ] || fail "gate.json tier"
summary "${A}" --gate --tier standard
[ "$(j "${A}/gate.json" '.fail | length')" = "5" ] || fail "standard fail count: $(j "${A}/gate.json" .fail)"
for want in 'Go fuzz crasher' 'exported function(s) on mapped paths' 'staticcheck reported' 'no rapid/quick property' 'corpus-hygiene'; do
  j "${A}/gate.json" '.fail[]' | grep -qF "${want}" || fail "standard fail list lacks '${want}': $(j "${A}/gate.json" .fail)"
done
summary "${A}"
{ [ "${rc}" -eq 0 ] && grep -q 'FAIL: 1 Go fuzz crasher' "${A}/summary.log"; } || fail "gate off must exit 0 and still print FAIL lines: $(cat "${A}/summary.log")"

echo "== go.py: a fuzz target that fails with no crasher, or is killed, blocks; a root-package crasher reproduces with ./"
E="${TMP}/fuzzerr"; cp -r "${A}" "${E}"
printf 'geo FuzzCovered 124\nauth FuzzAllowed 1\n' >> "${E}/fuzz-status.txt"
printf 'geo FuzzExtra\n' > "${E}/fuzz-skipped.txt"
printf 'testdata/fuzz/FuzzRoot/0a1b\n' >> "${E}/crashers.txt"
python3 -I "${ACT}/go.py" --art "${E}" > /dev/null
[ "$(j "${E}/go.json" '[.fuzz_errors[] | .package + ":" + .rc] | join(",")')" = "geo:124,auth:1" ] || fail "fuzz errors: $(j "${E}/go.json" .fuzz_errors)"
[ "$(j "${E}/go.json" '.crasher_details[] | select(.target=="FuzzRoot") | .reproduce')" = "go test -run='^FuzzRoot/0a1b\$' ." ] || fail "root reproduce: $(j "${E}/go.json" .crasher_details)"
summary "${E}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: fuzz target FuzzCovered in geo killed by the safety timeout (rc 124)' "${E}/summary.log" \
  && grep -q 'FAIL: fuzz target FuzzAllowed in auth failed without a new crasher' "${E}/summary.log" \
  && grep -q 'warn: 1 fuzz target(s) not run: the fuzz budget was spent' "${E}/summary.log"; } || fail "fuzz error gate: $(cat "${E}/summary.log")"

echo "== gate: nilaway and errcheck advisory at baseline, blocking at standard"
N="${TMP}/lint"; mkdir -p "${N}"
jq '.nilaway = 1 | .errcheck = 1 | .nilaway_lines = 2 | .errcheck_lines = 3 | .staticcheck = 0 | .crashers = [] | .crasher_details = [] | .uncovered = [] | .hygiene = [] | .high_risk_without_property = []' "${A}/go.json" > "${N}/go.json"
summary "${N}" --gate
{ [ "${rc}" -eq 0 ] && grep -q 'warn: nilaway' "${N}/summary.log" && grep -q 'warn: errcheck' "${N}/summary.log"; } || fail "nilaway/errcheck advisory: $(cat "${N}/summary.log")"
summary "${N}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: nilaway' "${N}/summary.log" && grep -q 'FAIL: errcheck' "${N}/summary.log"; } || fail "nilaway/errcheck at standard: $(cat "${N}/summary.log")"

echo "== gate: go vet findings always block"
B="${TMP}/vet"; mkdir -p "${B}"
jq '.vet = 2 | .vet_lines = 1 | .crashers = [] | .crasher_details = [] | .uncovered = [] | .hygiene = [] | .high_risk_without_property = [] | .staticcheck = 0' "${A}/go.json" > "${B}/go.json"
summary "${B}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: go vet reported findings' "${B}/summary.log"; } || fail "vet gate: $(cat "${B}/summary.log")"

echo "== gremlins: score excludes not viable; threshold gates"
cp "${FIX}/gremlins.json" "${B}/gremlins.json"
jq '.vet = 0' "${B}/go.json" > "${B}/g" && mv "${B}/g" "${B}/go.json"
summary "${B}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 0 ] && [ "$(j "${B}/summary.json" '.mutation_score == 60')" = "true" ]; } || fail "score: $(j "${B}/summary.json" .mutation_score) $(cat "${B}/summary.log")"
grep -q 'warn: 1 surviving mutant(s)' "${B}/summary.log" || fail "lived advisory"
summary "${B}" --gate --tier standard --mutation-threshold 60
[ "${rc}" -eq 0 ] || fail "a score equal to the threshold passes: $(cat "${B}/summary.log")"
summary "${B}" --gate --tier standard --mutation-threshold 0
{ [ "${rc}" -eq 0 ] && ! grep -q 'FAIL: mutation' "${B}/summary.log"; } || fail "threshold 0 is advisory"
summary "${B}" --gate --tier standard --mutation-threshold 75
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: mutation score 60.0% under the 75.0% threshold' "${B}/summary.log"; } || fail "threshold"

jq '.mapped_packages = 1' "${B}/go.json" > "${B}/g" && mv "${B}/g" "${B}/go.json"
rm "${B}/gremlins.json"
summary "${B}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no mutation score (gremlins did not run or wrote no report)' "${B}/summary.log"; } || fail "a threshold with no score must block: $(cat "${B}/summary.log")"
summary "${B}" --gate --tier standard
[ "${rc}" -eq 0 ] || fail "no threshold, no score passes: $(cat "${B}/summary.log")"

G="${TMP}/gremlins-incomplete"; mkdir -p "${G}"
jq '.mapped_packages = 2 | .gremlins_incomplete = [{"package": "geo", "rc": "124"}]' "${B}/go.json" > "${G}/go.json"; cp "${FIX}/gremlins.json" "${G}/"
summary "${G}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: gremlins produced no complete report for 1 package(s) (geo: 124)' "${G}/summary.log"; } || fail "incomplete gremlins with a threshold must block: $(cat "${G}/summary.log")"
summary "${G}" --gate --tier standard
{ [ "${rc}" -eq 0 ] && grep -q 'warn: gremlins produced no complete report' "${G}/summary.log"; } || fail "incomplete gremlins without a threshold warns: $(cat "${G}/summary.log")"

echo "== gate: a crashed tool or an unreadable artefact blocks"
C="${TMP}/crashed"; mkdir -p "${C}"
jq '.staticcheck = 2' "${B}/go.json" > "${C}/go.json"
summary "${C}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: staticcheck did not finish (rc 2)' "${C}/summary.log" && grep -q 'did not finish' "${C}/verify-brief.md"; } || fail "staticcheck rc 2 must block: $(cat "${C}/summary.log")"
cp "${B}/go.json" "${C}/go.json"; printf '{"files": ' > "${C}/gremlins.json"
summary "${C}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) gremlins.json' "${C}/summary.log"; } || fail "truncated gremlins.json must block: $(cat "${C}/summary.log")"
D="${TMP}/empty"; mkdir -p "${D}"
summary "${D}" --gate --tier standard
{ [ "${rc}" -eq 0 ] && grep -q 'No changed Go packages' "${D}/verify-brief.md"; } || fail "no changed packages must pass: $(cat "${D}/summary.log")"

echo "all verify-go checks passed"
