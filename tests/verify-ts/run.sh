#!/usr/bin/env bash
# Checks the verify-ts composite's scripts: the brief's tsc/fast-check/schema
# census (ts.py) with risk from verify-map.json and from the fallback globs,
# the boundary-contract AST check (entrypoints.mjs), the XState path runner on
# a good, a broken and an unbounded machine, the fallback typescript-eslint
# config, Stryker's score from a recorded mutation.json, and the gate rules
# (summary.py). Needs node, python3, jq, git and the example project's
# node_modules (docs/examples/verify/ts; install it first, scripts disabled).
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
export GITHUB_WORKSPACE="${ROOT}"  # the scripts read only inside the workspace and temp, as in the action
ACT="${ROOT}/.github/actions/verify-ts"
FIX="${HERE}/fixtures"
EXAMPLE="${ROOT}/docs/examples/verify/ts"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
[ -d "${EXAMPLE}/node_modules/typescript" ] || { echo "FAIL: install ${EXAMPLE} first (npm ci --ignore-scripts)" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }
summary() {  # <art> [args]; sets rc
  set +e
  GITHUB_OUTPUT="$1/out.txt" python3 -I "${ACT}/summary.py" --art "$1" "${@:2}" > "$1/summary.log" 2>&1
  rc=$?
  set -e
}

echo "== ts.py: brief fields, errors in changed files only, risk from verify-map.json"
A="${TMP}/ts"; mkdir -p "${A}"
cp "${FIX}/tsc/tsc.txt" "${FIX}/tsc/changed-ts.txt" "${A}/"
cd "${EXAMPLE}"
python3 -I "${ACT}/ts.py" --art "${A}" --tsc-rc 2 --map "${FIX}/tsc/verify-map.json" --prefix docs/examples/verify/ts/ > "${A}/ts.log"
[ "$(j "${A}/ts.json" '[.tsc, .tsc_errors_all, .tsc_errors_changed, .changed, .test_files, .schema_files] | join(",")')" = "2,3,2,3,1,1" ] || fail "brief fields: $(cat "${A}/ts.json")"
[ "$(j "${A}/ts.json" '.property_files | join(",")')" = "test/bbox.property.test.ts" ] || fail "property files"
[ "$(j "${A}/ts.json" '.high_risk | join(",")')" = "src/bbox.ts" ] || fail "high risk from map: $(j "${A}/ts.json" .high_risk)"
[ "$(j "${A}/ts.json" '.mapped | join(",")')" = "src/bbox.ts,src/upload.machine.ts" ] || fail "mapped"
[ "$(j "${A}/ts.json" '.high_risk_without_property | length')" = "0" ] || fail "bbox has a fast-check property"
grep -q '^  tsc rc=2: 2 error(s) in changed files (3 total); 1/1 changed test file(s) use fast-check; 1 changed file(s) declare schemas; 0 high-risk' "${A}/ts.log" || fail "ts line: $(cat "${A}/ts.log")"

echo "== ts.py: map keys are repository paths; another package's src/bbox.ts is not this one"
python3 -I "${ACT}/ts.py" --art "${A}" --tsc-rc 0 --map "${FIX}/tsc/verify-map.json" --prefix packages/other/ > /dev/null
[ "$(j "${A}/ts.json" '[.high_risk, .mapped] | map(length) | join(",")')" = "0,0" ] || fail "prefix: $(cat "${A}/ts.json")"

echo "== ts.py: fallback globs; a high-risk module no fast-check test imports"
python3 -I "${ACT}/ts.py" --art "${A}" --tsc-rc 0 --high-risk-globs '**/src/**' > /dev/null
[ "$(j "${A}/ts.json" '.high_risk_without_property | join(",")')" = "src/upload.machine.ts" ] || fail "without property: $(j "${A}/ts.json" .high_risk_without_property)"
[ "$(j "${A}/ts.json" '.mapped | join(",")')" = "src/bbox.ts,src/upload.machine.ts" ] || fail "fallback mapped = high risk"

echo "== ts.py: a property covers the module its test imports, not every file with the same name"
G="${TMP}/samename"; mkdir -p "${G}/src/geometry" "${G}/src/tiles" "${G}/test" "${G}/art"
touch "${G}/src/geometry/index.ts" "${G}/src/tiles/index.ts"
printf 'import fc from "fast-check";\nimport { area } from "../src/geometry";\nfc.assert(fc.property(fc.integer(), (n) => area(n) >= 0));\n' > "${G}/test/geo.property.test.ts"
printf 'src/geometry/index.ts\nsrc/tiles/index.ts\n' > "${G}/art/changed-ts.txt"
( cd "${G}" && git init -q && git add -A && python3 -I "${ACT}/ts.py" --art "${G}/art" --tsc-rc 0 --high-risk-globs '**/src/**' > /dev/null )
[ "$(j "${G}/art/ts.json" '.high_risk_without_property | join(",")')" = "src/tiles/index.ts" ] || fail "same-name match: $(j "${G}/art/ts.json" .high_risk_without_property)"

echo "== entrypoints.mjs: validated, unvalidated, typed and untyped exported functions"
B="${TMP}/entry"; mkdir -p "${B}/src"
# a project of its own, so the type checker resolves zod from node_modules as in the action
ln -s "${EXAMPLE}/node_modules" "${B}/node_modules"; cp "${EXAMPLE}/package.json" "${EXAMPLE}/tsconfig.json" "${B}/"
cp "${FIX}/entry/handlers.ts" "${FIX}/entry/bypass.ts" "${B}/src/"
echo "src/handlers.ts" > "${B}/files.txt"
node "${ACT}/entrypoints.mjs" "${B}" "${B}/files.txt" "${B}/entrypoints.json" > "${B}/entry.log"
[ "$(j "${B}/entrypoints.json" '.[0].unvalidated | join(",")')" = "createUnvalidated,untypedArrow,jsonOnly" ] || fail "unvalidated: $(cat "${B}/entrypoints.json")"
[ "$(j "${B}/entrypoints.json" '[.[0].functions[] | .name + "=" + (.validated|tostring)] | join(" ")')" = "createValidated=true createUnvalidated=false typed=false untypedArrow=false safeArrow=true jsonOnly=false" ] || fail "functions: $(j "${B}/entrypoints.json" '.[0].functions')"
[ "$(j "${B}/entrypoints.json" '.[0].branded')" = "1" ] || fail "branded count"
grep -q '^  1 file(s) checked, 6 exported function(s), 3 unvalidated entry point(s)$' "${B}/entry.log" || fail "entry line: $(cat "${B}/entry.log")"
echo "src/bypass.ts" > "${B}/bypass.txt"
node "${ACT}/entrypoints.mjs" "${B}" "${B}/bypass.txt" "${B}/bypass.json" > /dev/null
[ "$(j "${B}/bypass.json" '.[0].unvalidated | join(",")')" = "identityParse,unrelatedMethod,differentValue,nestedCallback,droppedSafeParse" ] || fail "a call merely named parse must not validate: $(j "${B}/bypass.json" '.[0].functions')"
echo "src/bbox.ts" > "${B}/example.txt"
node "${ACT}/entrypoints.mjs" "${EXAMPLE}" "${B}/example.txt" "${B}/example.json" > /dev/null
[ "$(j "${B}/example.json" '.[0].unvalidated | length')" = "0" ] || fail "example normalizeBbox must count as validated: $(cat "${B}/example.json")"

echo "== xstate-paths: good machine passes, a throwing entry action fails its path, orphan state unreached, unbounded context value-only, a delayed path skipped, an unimportable module recorded"
P="${TMP}/proj"; mkdir -p "${P}/src" "${P}/.verify-ts"
ln -s "${EXAMPLE}/node_modules" "${P}/node_modules"
cp "${EXAMPLE}/package.json" "${EXAMPLE}/tsconfig.json" "${P}/"
cp "${FIX}/machines/"*.ts "${P}/src/"
cp "${ACT}/xstate-paths.test.mjs" "${P}/.verify-ts/"
printf 'export default { test: { include: [".verify-ts/*.test.mjs"], root: process.cwd() } };\n' > "${P}/.verify-ts/vitest.config.mjs"
cd "${P}"
VERIFY_TS_MACHINES="[\"${P}/src/good.machine.ts\",\"${P}/src/broken.machine.ts\",\"${P}/src/counter.machine.ts\",\"${P}/src/delayed.machine.ts\",\"${P}/src/sideeffect.machine.ts\"]" VERIFY_TS_XSTATE_OUT="${P}/xstate.json" VERIFY_TS_XSTATE_LIMIT=50 \
  node_modules/.bin/vitest run --config .verify-ts/vitest.config.mjs > "${P}/xstate.txt" 2>&1 || true
[ -s "${P}/xstate.json" ] || fail "no xstate.json: $(tail -30 "${P}/xstate.txt")"
[ "$(j "${P}/xstate.json" '.[] | select(.machine=="doorMachine") | [.paths, .executed, (.failures|length), (.unreached|length), .bound] | join(",")')" = "3,3,0,0,context" ] || fail "door: $(j "${P}/xstate.json" '.[] | select(.machine=="doorMachine")')"
[ "$(j "${P}/xstate.json" '.[] | select(.machine=="jobMachine") | .failures | length')" -ge 1 ] || fail "job failure: $(j "${P}/xstate.json" '.[] | select(.machine=="jobMachine")')"
j "${P}/xstate.json" '.[] | select(.machine=="jobMachine") | .failures[0].path' | grep -q 'CRASH' || fail "failing path names CRASH"
[ "$(j "${P}/xstate.json" '.[] | select(.machine=="jobMachine") | .unreached | join(",")')" = "orphan" ] || fail "orphan unreached"
[ "$(j "${P}/xstate.json" '.[] | select(.machine=="counterMachine") | .bound')" = "value-only" ] || fail "counter bound: $(j "${P}/xstate.json" '.[] | select(.machine=="counterMachine")')"
[ "$(j "${P}/xstate.json" '.[] | select(.machine=="timerMachine") | [(.skipped >= 1), (.failures|length), (.executed >= 1)] | join(",")')" = "true,0,true" ] || fail "timer: delayed path must be skipped, not failed: $(j "${P}/xstate.json" '.[] | select(.machine=="timerMachine")')"
j "${P}/xstate.json" '.[] | select(.import_error) | .file + " " + .import_error' | grep -q 'sideeffect.machine.ts .*import-time side effect' || fail "import error not recorded: $(j "${P}/xstate.json" '[.[] | .file]')"

echo "== eslint fallback config: typescript-eslint strict flags any, unsafe returns and a non-exhaustive switch"
cp "${FIX}/entry/handlers.ts" "${FIX}/entry/switch.ts" "${P}/src/"
cp "${ACT}/eslint.verify.config.mjs" "${P}/.verify-ts/eslint.config.mjs"
set +e
node_modules/.bin/eslint --config .verify-ts/eslint.config.mjs --no-warn-ignored --format json --output-file "${P}/eslint.json" src/handlers.ts src/switch.ts
erc=$?
set -e
[ "${erc}" -eq 1 ] || fail "eslint rc ${erc}"
rules="$(j "${P}/eslint.json" '[.[].messages[].ruleId] | join(",")')"
for r in no-explicit-any no-unsafe-return switch-exhaustiveness-check; do
  grep -q "@typescript-eslint/${r}" <<< "${rules}" || fail "${r} not reported: ${rules}"
done

echo "== summary/gate: baseline advisory, standard blocking"
C="${TMP}/gate"; mkdir -p "${C}/reports"
cp "${A}/ts.json" "${C}/"   # fallback run: upload.machine.ts high-risk with no property
jq '.tsc_errors_changed = 2' "${C}/ts.json" > "${C}/t" && mv "${C}/t" "${C}/ts.json"
jq '.[0].file = "src/bbox.ts"' "${B}/entrypoints.json" > "${C}/entrypoints.json"
summary "${C}" --gate
[ "${rc}" -eq 0 ] || fail "baseline must pass: $(cat "${C}/summary.log")"
grep -q 'warn: 2 TypeScript error(s) in changed files under the strictest flags' "${C}/summary.log" || fail "tsc advisory"
grep -q 'warn: 3 exported entry point(s) on mapped paths take untrusted input without a schema parse' "${C}/summary.log" || fail "entry advisory: $(cat "${C}/summary.log")"
grep -q 'warn: 1 high-risk file(s) with no fast-check property' "${C}/summary.log" || fail "property advisory"
summary "${C}" --gate --strict
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: 2 TypeScript error(s)' "${C}/summary.log"; } || fail "strict tsc must block"
summary "${C}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && [ "$(j "${C}/gate.json" '.fail | length')" = "3" ]; } || fail "standard: $(cat "${C}/summary.log")"
[ "$(head -n 1 "${C}/verify-brief.md")" = "<!-- verify-ts -->" ] || fail "brief marker"
grep -q '| `src/bbox.ts:10` `createUnvalidated` | body |' "${C}/verify-brief.md" || fail "entry table: $(grep createUnvalidated "${C}/verify-brief.md")"
[ "$(j "${C}/summary.json" '[.tool, .ts_errors_changed, .ts_property_files, .unvalidated_entry_points, .ts_no_property_high_risk, (.bare_high_risk == null), (.counterexamples == null)] | join(",")')" = "ts,2,1,3,1,true,true" ] || fail "summary.json: $(cat "${C}/summary.json")"

echo "== summary/gate: ESLint errors and XState failures always block"
D="${TMP}/gate2"; mkdir -p "${D}"
echo '{"tsc": 0, "tsc_errors_all": 0, "tsc_errors_changed": 0, "changed": 1, "test_files": 0, "property_files": [], "schema_files": 0, "high_risk": [], "mapped": [], "high_risk_without_property": []}' > "${D}/ts.json"
cp "${P}/eslint.json" "${D}/eslint.json"
summary "${D}" --gate --eslint-rc 1
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: .* ESLint error(s) in changed files' "${D}/summary.log"; } || fail "eslint must block: $(cat "${D}/summary.log")"
rm "${D}/eslint.json"
summary "${D}" --gate --eslint-rc 2
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: ESLint did not finish (rc 2)' "${D}/summary.log" && grep -q 'did not finish' "${D}/verify-brief.md"; } || fail "eslint crash must block, not read clean: $(cat "${D}/summary.log")"
cp "${P}/xstate.json" "${D}/xstate.json"
summary "${D}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: .* XState path(s) failed when executed' "${D}/summary.log" && grep -q 'warn: 1 XState state(s) unreached' "${D}/summary.log"; } || fail "xstate gate: $(cat "${D}/summary.log")"
grep -q 'counterMachine`: traversal exceeded the state limit' "${D}/verify-brief.md" || fail "value-only note"
grep -q 'FAIL: 1 machine module(s) could not be imported' "${D}/summary.log" || fail "import failure must block: $(cat "${D}/summary.log")"
grep -q 'XState path(s) skipped: they need an event the actor raises itself' "${D}/summary.log" || fail "skipped advisory"

echo "== summary/gate: Stryker score from mutation.json (errors excluded) and threshold"
E="${TMP}/gate3"; mkdir -p "${E}/reports"
cp "${D}/ts.json" "${E}/"; cp "${FIX}/mutation.json" "${E}/reports/mutation.json"
summary "${E}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 0 ] && [ "$(j "${E}/summary.json" '.mutation_score == 60')" = "true" ]; } || fail "score: $(j "${E}/summary.json" .mutation_score) $(cat "${E}/summary.log")"
grep -q '^mutation-score=60.0$' "${E}/out.txt" || fail "output: $(cat "${E}/out.txt")"
summary "${E}" --gate --tier standard --mutation-threshold 60
[ "${rc}" -eq 0 ] || fail "a score equal to the threshold passes: $(cat "${E}/summary.log")"
summary "${E}" --gate --tier standard --mutation-threshold 80
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: mutation score 60.0% under the 80.0% threshold' "${E}/summary.log"; } || fail "threshold: $(cat "${E}/summary.log")"
rm "${E}/reports/mutation.json"; jq '.mapped = ["src/bbox.ts"]' "${D}/ts.json" > "${E}/ts.json"
summary "${E}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no mutation score (Stryker did not run or wrote no report)' "${E}/summary.log"; } || fail "a threshold with no score must block: $(cat "${E}/summary.log")"

echo "== summary/gate: empty artefact, no tsconfig, unreadable artefact"
G="${TMP}/gate4"; mkdir -p "${G}"
summary "${G}" --gate --tier standard
{ [ "${rc}" -eq 0 ] && grep -q 'No changed TypeScript' "${G}/verify-brief.md" && grep -q '^blocking=0$' "${G}/out.txt"; } || fail "no changed files must pass: $(cat "${G}/summary.log")"
jq '.tsc = -1' "${D}/ts.json" > "${G}/ts.json"
summary "${G}" --gate
grep -q 'no tsconfig.json, or typescript not installed' "${G}/verify-brief.md" || fail "tsc -1 row: $(cat "${G}/verify-brief.md")"
jq '.tsc = 2 | .tsc_errors_all = 0 | .tsc_errors_changed = 0' "${D}/ts.json" > "${G}/ts.json"
summary "${G}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: tsc did not type-check (rc 2' "${G}/summary.log" && grep -q 'did not type-check' "${G}/verify-brief.md"; } || fail "tsc config error must block at standard: $(cat "${G}/summary.log")"
summary "${G}" --gate
{ [ "${rc}" -eq 0 ] && grep -q 'warn: tsc did not type-check' "${G}/summary.log"; } || fail "tsc config error is advisory at baseline: $(cat "${G}/summary.log")"
jq '.tsc = 0' "${D}/ts.json" > "${G}/ts.json"
printf '{"files": ' > "${G}/xstate.json"
summary "${G}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) xstate.json' "${G}/summary.log"; } || fail "a truncated artefact must block: $(cat "${G}/summary.log")"

echo "== seals: the summary step blocks on results changed after their rung, drops results of rungs that never ran"
S="${TMP}/seal"; mkdir -p "${S}"
# the composite's summary step as written in action.yml (8-space indented run block)
awk '/^    - id: summary$/ {s = 1} s && /^      run: \|$/ {r = 1; next} r && /^    - / {exit} r {sub(/^        /, ""); print}' "${ACT}/action.yml" > "${TMP}/summary-step.sh"
grep -q 'summary.py' "${TMP}/summary-step.sh" || fail "summary step not found in action.yml"
seal() { (cd "${S}" && sha256sum -- "$@") | sha256sum | cut -c1-64; }
sealstep() {  # [env...]: runs the step with the env the composite passes; sets rc
  : > "${TMP}/seal-out.txt"
  set +e
  env ART="${S}" TIER=baseline STRICT=false THRESHOLD=0 ESLINT_RC=-1 GATE=true GITHUB_ACTION_PATH="${ACT}" \
    GITHUB_OUTPUT="${TMP}/seal-out.txt" GITHUB_STEP_SUMMARY="${TMP}/seal-summary.md" \
    VERIFIER="$(cat "${ACT}"/*.py "${ACT}"/*.mjs "${ACT}/../verify-map/riskglobs.py" | sha256sum | cut -c1-64)" \
    SEAL_TSC="" SEAL_ESLINT="" SEAL_ENTRYPOINTS="" SEAL_XSTATE="" SEAL_STRYKER="" "$@" \
    bash -euo pipefail "${TMP}/summary-step.sh" > "${TMP}/seal.log" 2>&1
  rc=$?
  set -e
}
cp "${A}/ts.json" "${S}/ts.json"
echo '[{"file": "a.ts", "functions": [], "unvalidated": ["handler"]}]' > "${S}/entrypoints.json"
sealstep SEAL_TSC="$(seal ts.json)" SEAL_ENTRYPOINTS="$(seal entrypoints.json)" TIER=standard
[ "${rc}" -eq 1 ] || fail "sealed unvalidated entry point must block at standard: $(cat "${TMP}/seal.log")"
want="$(seal entrypoints.json)"; echo '[]' > "${S}/entrypoints.json"
sealstep SEAL_TSC="$(seal ts.json)" SEAL_ENTRYPOINTS="${want}" TIER=standard
{ [ "${rc}" -eq 1 ] && jq -e '.fail == ["results changed after their rung ran (project code wrote them): entrypoints.json"]' "${S}/gate.json" > /dev/null; } \
  || fail "an entrypoints.json rewritten after its rung must block: $(cat "${TMP}/seal.log")"
echo '[{"filePath": "x", "errorCount": 0, "messages": []}]' > "${S}/eslint.json"
sealstep SEAL_TSC="$(seal ts.json)" SEAL_ENTRYPOINTS="$(seal entrypoints.json)"
{ [ "${rc}" -eq 0 ] && [ ! -e "${S}/eslint.json" ]; } || fail "an eslint.json from a rung that never ran must be dropped: $(cat "${TMP}/seal.log")"
sealstep SEAL_TSC="$(seal ts.json)" VERIFIER=0000
{ [ "${rc}" -eq 1 ] && jq -e '.fail[0] | test("verifier scripts")' "${S}/gate.json" > /dev/null; } || fail "a changed verifier must block"

echo "all verify-ts checks passed"
