#!/usr/bin/env bash
# Checks the verify-python composite's scripts: the contract census (every
# contract spelling, route decorators not contracts, private functions
# skipped, only diff-touched functions, high risk from the fallback globs and
# from verify-map.json, opaque C-extension boundaries), the CrossHair parser
# on a real counterexample, an import failure and the example module's
# confirmed postconditions, diffbehavior on a sample refactor (also from a
# subdirectory), mutmut targets, the summary counters and the gate
# (counterexample, CrossHair error, mypy, properties, strict and tier-standard
# high-risk, opaque exemption, mutation threshold on fixed results, corrupt
# output) and a mutmut smoke run on the example. Needs a venv with the pins in
# .github/actions/verify-python/requirements.txt (VERIFY_BIN = its bin
# directory; created here when unset), git and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
ACT="${ROOT}/.github/actions/verify-python"
FIX="${HERE}/fixtures"
EXAMPLE="${ROOT}/docs/examples/verify/python"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

if [ -z "${VERIFY_BIN:-}" ]; then
  python3 -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -m pip install --quiet --disable-pip-version-check -r "${ACT}/requirements.txt"
  VERIFY_BIN="${TMP}/env/bin"
fi
PY="${VERIFY_BIN}/python"

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }
st() { mkdir -p "$1/status"; echo "$3" > "$1/status/$2"; }  # <art> <rung> <exit code>
summary() {  # <art> [args]; sets rc, writes <art>/summary.json and gate.json
  set +e
  GITHUB_OUTPUT="$1/out.txt" "${PY}" -I "${ACT}/summary.py" --art "$1" "${@:2}" > "$1/summary.log" 2>&1
  rc=$?
  set -e
}

echo "== census: every contract spelling, private skipped, fallback high risk, opaque boundaries"
A="${TMP}/census"; mkdir -p "${A}"
cd "${ROOT}"
printf '%s\n' tests/verify-python/fixtures/census/contracted.py tests/verify-python/fixtures/census/auth/session.py tests/verify-python/fixtures/census/opaque.py tests/verify-python/fixtures/census/missing.py > "${A}/changed.txt"
"${PY}" -I "${ACT}/census.py" --changed "${A}/changed.txt" --output "${A}/census.json" > "${A}/census.log"
grep -q '^  10 public function(s) changed, 5 contracted, 2 uncontracted on high-risk paths, 3 crossing an opaque boundary$' "${A}/census.log" || fail "census line: $(cat "${A}/census.log")"
[ "$(j "${A}/census.json" '[.[] | select(.file | endswith("contracted.py")) | .name + "=" + (.contracts | join("+"))] | join(" ")')" = "with_icontract=ensure+require with_deal=post+pre with_pep316=PEP316 with_assert=assert" ] || fail "contract kinds: $(j "${A}/census.json" '.[] | .name')"
[ "$(j "${A}/census.json" '[.[] | select(.file | endswith("session.py")) | .high_risk] | all')" = "true" ] || fail "auth path not high risk"
[ "$(j "${A}/census.json" '[.[] | select(.file | endswith("contracted.py")) | .high_risk] | any')" = "false" ] || fail "contracted.py high risk without a map"
[ "$(j "${A}/census.json" '[.[] | select(.file | endswith("opaque.py")) | .name + "=" + (.opaque | join("+"))] | join(" ")')" = "buffer_metres=shapely reproject=pyproj mean_of=numpy pure=" ] || fail "opaque: $(j "${A}/census.json" '.[] | select(.file | endswith("opaque.py"))')"

echo "== census: risk comes from verify-map.json when given"
"${PY}" -I "${ACT}/census.py" --changed "${A}/changed.txt" --map "${FIX}/census/verify-map.json" --output "${A}/census-map.json" > "${A}/census-map.log"
[ "$(j "${A}/census-map.json" '[.[] | select(.file | endswith("contracted.py")) | .high_risk] | all')" = "true" ] || fail "map risk not applied"
# the map comes from the PR: its low entry cannot pull auth/ below the HIGH_RISK_GLOBS floor
[ "$(j "${A}/census-map.json" '[.[] | select(.file | endswith("session.py")) | .high_risk] | all')" = "true" ] || fail "map low risk downgraded a fallback high-risk path"
grep -q '2 uncontracted on high-risk paths' "${A}/census-map.log" || fail "map census line: $(cat "${A}/census-map.log")"

echo "== census: map keys are repository-relative (--prefix), not matched by suffix"
cd "${ROOT}/tests/verify-python"
printf '%s\n' fixtures/census/contracted.py > "${A}/changed-sub.txt"
"${PY}" -I "${ACT}/census.py" --changed "${A}/changed-sub.txt" --prefix tests/verify-python/ --map "${FIX}/census/verify-map.json" --output "${A}/census-prefix.json" > /dev/null
[ "$(j "${A}/census-prefix.json" '[.[] | .high_risk] | all')" = "true" ] || fail "prefix lookup"
"${PY}" -I "${ACT}/census.py" --changed "${A}/changed-sub.txt" --map "${FIX}/census/verify-map.json" --high-risk-globs "nothing/**" --output "${A}/census-noprefix.json" > /dev/null
[ "$(j "${A}/census-noprefix.json" '[.[] | .high_risk] | any')" = "false" ] || fail "a suffix match must not pick a map entry"
cd "${ROOT}"

echo "== census: fallback globs match gitignore-style (a directory glob covers its files)"
"${PY}" -I "${ACT}/census.py" --changed "${A}/changed.txt" --high-risk-globs "tests/verify-python/fixtures/census" --output "${A}/census-dir.json" > /dev/null
[ "$(j "${A}/census-dir.json" '[.[] | .high_risk] | all')" = "true" ] || fail "directory glob"

echo "== census: route and permission decorators are not contracts"
echo tests/verify-python/fixtures/census/auth/routes.py > "${A}/routes.txt"
"${PY}" -I "${ACT}/census.py" --changed "${A}/routes.txt" --output "${A}/routes.json" > "${A}/routes.log"
grep -q '^  2 public function(s) changed, 0 contracted, 2 uncontracted on high-risk paths' "${A}/routes.log" || fail "routes: $(cat "${A}/routes.log")"

echo "== census: with --diff only functions whose lines the diff touches count"
printf '%s\n' '+++ b/tests/verify-python/fixtures/census/opaque.py' '@@ -22,0 +23,1 @@' '+x' > "${A}/touch.diff"
echo tests/verify-python/fixtures/census/opaque.py > "${A}/opaque.txt"
"${PY}" -I "${ACT}/census.py" --changed "${A}/opaque.txt" --diff "${A}/touch.diff" --output "${A}/touch.json" > /dev/null
[ "$(j "${A}/touch.json" '[.[] | .name] | join(" ")')" = "pure" ] || fail "diff-touched functions: $(j "${A}/touch.json" '[.[] | .name]')"
[ "$(j "${A}/touch.json" '.[0] | [.first_line, .end_line] | join("-")')" = "22-23" ] || fail "span: $(j "${A}/touch.json" '.[0]')"

echo "== census: a C-quoted diff header (non-ASCII or quote in the name) still marks the file's functions"
Q="${TMP}/quoted"; mkdir -p "${Q}"
cp "${FIX}/census/opaque.py" "${Q}/naïve \"q\".py"
printf '%s\n' '+++ "b/na\303\257ve \"q\".py"' '@@ -22,0 +23,1 @@' '+x' > "${Q}/touch.diff"
printf '%s\n' 'naïve "q".py' > "${Q}/changed.txt"
(cd "${Q}" && "${PY}" -I "${ACT}/census.py" --changed changed.txt --diff touch.diff --output census.json > /dev/null)
[ "$(j "${Q}/census.json" '[.[] | .name] | join(" ")')" = "pure" ] || fail "quoted diff header: $(cat "${Q}/census.json")"

echo "== mutmut targets: changed functions and methods, src. dropped"
cd "${FIX}/targets"
echo '[{"file": "src/pkg/mod.py", "line": 1}, {"file": "src/pkg/mod.py", "line": 10}]' > "${A}/targets-census.json"
[ "$("${PY}" -I "${ACT}/targets.py" "${A}/targets-census.json" | paste -sd' ')" = "pkg.mod.x_changed* pkg.mod.xǁBoxǁopen*" ] || fail "targets: $("${PY}" -I "${ACT}/targets.py" "${A}/targets-census.json")"
cd "${ROOT}"

echo "== crosshair: a false postcondition is a counterexample (rule crosshair.counterexample, error)"
B="${TMP}/cex"; mkdir -p "${B}/status"
cd "${FIX}/cex"
set +e
"${VERIFY_BIN}/crosshair" check --analysis_kind=asserts,PEP316,icontract,deal --per_path_timeout 3 --per_condition_timeout 45 --report_all bad.py > "${B}/crosshair.txt" 2> "${B}/crosshair.err"
echo $? > "${B}/status/crosshair"
set -e
sed -i "s|^${PWD}/||" "${B}/crosshair.txt"
"${PY}" -I "${ACT}/crosshair.py" --text "${B}/crosshair.txt" --sarif "${B}/crosshair.sarif" --json "${B}/crosshair.json" > "${B}/parse.log"
[ "$(j "${B}/crosshair.json" '.counterexamples | length')" = "1" ] || fail "counterexamples: $(cat "${B}/crosshair.txt")"
[ "$(j "${B}/crosshair.json" '.counterexamples[0] | .file + ":" + (.line|tostring)')" = "bad.py:5" ] || fail "counterexample location: $(j "${B}/crosshair.json" '.counterexamples[0]')"
[ "$(j "${B}/crosshair.sarif" '.runs[0].results[] | select(.ruleId == "crosshair.counterexample") | .level')" = "error" ] || fail "sarif rule"
[ "$(j "${B}/crosshair.sarif" '.runs[0].tool.driver.rules | map(.id) | join(",")')" = "crosshair.counterexample,crosshair.not-verified" ] || fail "sarif rules"
grep -q '^  1 counterexample(s), ' "${B}/parse.log" || fail "parse line: $(cat "${B}/parse.log")"
summary "${B}" --gate
[ "${rc}" -eq 1 ] || fail "counterexample must block: $(cat "${B}/summary.log")"
grep -q '^  FAIL: 1 CrossHair counterexample(s): a stated contract is false$' "${B}/summary.log" || fail "gate text: $(cat "${B}/summary.log")"
[ "$(j "${B}/summary.json" '.counterexamples, .tool, .strict' | paste -sd,)" = "1,python,false" ] || fail "summary.json: $(cat "${B}/summary.json")"
[ "$(j "${B}/summary.json" 'has("gate") or has("tier")')" = "false" ] || fail "gate and tier belong in gate.json"
[ "$(j "${B}/gate.json" '.tier, (.fail | length)' | paste -sd,)" = "baseline,1" ] || fail "gate.json: $(cat "${B}/gate.json")"
head -1 "${B}/verify-brief.md" | grep -qx '<!-- verify-python -->' || fail "brief marker"
grep -q '^| `bad.py:5` | `false when calling inc(' "${B}/verify-brief.md" || fail "brief counterexample row: $(grep 'bad.py' "${B}/verify-brief.md")"

echo "== brief: CrossHair text is inert in the PR comment (no links, no table breaks)"
X="${TMP}/inert"; mkdir -p "${X}/status"; echo 1 > "${X}/status/crosshair"
jq -n '{counterexamples: [{file: "a.py", line: 1, msg: "false when calling f(\"[click](https://evil.example) | <img src=x> `x`\")"}], unverified: [], exhausted: []}' > "${X}/crosshair.json"
summary "${X}"
row="$(grep '^| `a.py:1`' "${X}/verify-brief.md")"
[ "${row}" = '| `a.py:1` | `false when calling f("[click](https://evil.example) \| <img src=x> '"'"'x'"'"'")` |' ] || fail "escaped row: ${row}"
ln -s /etc/hostname "${X}/census.json"
summary "${X}"
{ [ "${rc}" -ne 0 ] && grep -q 'outside the workspace' "${X}/summary.log"; } || fail "a result linked outside the output directory must be refused: $(cat "${X}/summary.log")"
"${PY}" -I "${ACT}/crosshair.py" --text "${B}/crosshair.txt" --sarif "${B}/prefixed.sarif" --json "${B}/prefixed.json" --uri-prefix sub/dir/ > /dev/null
[ "$(j "${B}/prefixed.sarif" '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri')" = "sub/dir/bad.py" ] || fail "SARIF URI prefix"
[ "$(j "${B}/prefixed.json" '.counterexamples[0].file')" = "bad.py" ] || fail "JSON keeps working-directory paths"

echo "== crosshair: a file that cannot be imported exits 2 and blocks"
B2="${TMP}/importerr"; mkdir -p "${B2}/status"
set +e
env -u VERIFY_PYTHON_FIXTURE_UNSET "${VERIFY_BIN}/crosshair" check --analysis_kind=asserts,PEP316,icontract,deal --per_condition_timeout 5 --report_all sideeffect.py > "${B2}/crosshair.txt" 2> "${B2}/crosshair.err"
xrc=$?
set -e
[ "${xrc}" -eq 2 ] || fail "import failure exit ${xrc} (want 2)"
echo 0 > "${B2}/status/crosshair"; echo sideeffect.py > "${B2}/status/crosshair-errors"
"${PY}" -I "${ACT}/crosshair.py" --text "${B2}/crosshair.txt" --sarif "${B2}/crosshair.sarif" --json "${B2}/crosshair.json" > /dev/null
summary "${B2}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: CrossHair could not analyse 1 file(s) (import error or crash): sideeffect.py' "${B2}/summary.log"; } || fail "import failure must block: $(cat "${B2}/summary.log")"
grep -q 'crosshair.err (last lines)' "${B2}/verify-brief.md" || fail "brief shows crosshair.err"

echo "== crosshair: the example module's child() postconditions are confirmed over all paths"
C="${TMP}/example"; mkdir -p "${C}/status"
cd "${EXAMPLE}"
echo tiles/quadkey.py > "${C}/changed-py.txt"
"${PY}" -I "${ACT}/census.py" --changed "${C}/changed-py.txt" --output "${C}/census.json" > "${C}/census.log"
grep -q '^  4 public function(s) changed, 4 contracted, 0 uncontracted' "${C}/census.log" || fail "example census: $(cat "${C}/census.log")"
set +e
PYTHONPATH="${PWD}" "${VERIFY_BIN}/crosshair" check --analysis_kind=asserts,PEP316,icontract,deal --per_path_timeout 3 --per_condition_timeout 45 --report_all tiles/quadkey.py > "${C}/crosshair.txt" 2> "${C}/crosshair.err"
echo $? > "${C}/status/crosshair"
set -e
sed -i "s|^${PWD}/||" "${C}/crosshair.txt"
"${PY}" -I "${ACT}/crosshair.py" --text "${C}/crosshair.txt" --sarif "${C}/crosshair.sarif" --json "${C}/crosshair.json" > "${C}/parse.log"
[ "$(j "${C}/crosshair.json" '.counterexamples | length')" = "0" ] || fail "example counterexample: $(j "${C}/crosshair.json" '.counterexamples')"
[ "$(j "${C}/crosshair.json" '.exhausted | length')" -ge 3 ] || fail "child() not confirmed: $(cat "${C}/crosshair.txt")"
[ "$(j "${C}/crosshair.json" '.unverified | length')" -ge 1 ] || fail "expected encode/decode not confirmed"
"${PY}" -m mypy --strict tiles > "${C}/mypy.txt" 2>&1 || fail "example mypy: $(cat "${C}/mypy.txt")"
"${PY}" -m pytest -q -m property -p no:cacheprovider tests > "${C}/pytest.txt" 2>&1 || fail "example properties: $(tail -5 "${C}/pytest.txt")"
grep -q '3 passed' "${C}/pytest.txt" || fail "expected 3 properties: $(tail -1 "${C}/pytest.txt")"

echo "== gate: tiles is a high-risk path; not confirmed is advisory at baseline and blocks at standard"
st "${C}" mypy 0; st "${C}" properties 0
summary "${C}" --gate
[ "${rc}" -eq 0 ] || fail "baseline must pass: $(cat "${C}/summary.log")"
grep -q 'warn: .* contract(s) not confirmed within budget' "${C}/summary.log" || fail "advisory missing: $(cat "${C}/summary.log")"
[ "$(j "${C}/summary.json" '.exhausted >= 3 and .unverified >= 1 and .changed_public == 4 and .contracted == 4 and .bare_high_risk == 0 and .mypy == 0 and .properties == 0')" = "true" ] || fail "example summary: $(cat "${C}/summary.json")"
grep -q '^counterexamples=0$' "${C}/out.txt" || fail "outputs: $(cat "${C}/out.txt")"
summary "${C}" --gate --tier standard
[ "${rc}" -eq 1 ] || fail "standard must block on an unconfirmed high-risk contract: $(cat "${C}/summary.log")"
grep -q 'not confirmed within budget (tier standard)' "${C}/summary.log" || fail "standard text: $(cat "${C}/summary.log")"
st "${C}" mypy 1; summary "${C}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: mypy --strict reported errors' "${C}/summary.log"; } || fail "mypy must block"
summary "${C}" --mypy-rc 1 2>/dev/null; [ "${rc}" -eq 2 ] || fail "the rc flags are gone: status/ is the only transport"
summary "${C}"
[ "${rc}" -eq 0 ] || fail "without --gate nothing blocks"
st "${C}" mypy 0; st "${C}" properties 1; summary "${C}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: pytest -m property failed' "${C}/summary.log"; } || fail "property failure must block"
st "${C}" properties 5; summary "${C}" --gate
[ "${rc}" -eq 0 ] || fail "no property tests collected is not a failure"
grep -q '^no property tests collected$' "${C}/verify-brief.md" || fail "brief properties line"
st "${C}" mypy 1; st "${C}" properties 1; echo '[]' > "${C}/diffbehavior.json"; summary "${C}" --gate --tier standard
[ "$(j "${C}/gate.json" '(.fail[0] | startswith("mypy")) and (.fail[1] | startswith("pytest")) and (.fail[2] | test("not confirmed")) and (.fail | length == 3)')" = "true" ] || fail "fail order: $(j "${C}/gate.json" '.fail')"
rm -f "${C}/status/mypy" "${C}/status/properties" "${C}/diffbehavior.json"

echo "== gate: tier standard, unconfirmed contracts that are not high risk or are opaque only warn"
G="${TMP}/standard"; mkdir -p "${G}"
st "${G}" crosshair 0
echo '{"counterexamples": [], "exhausted": [], "unverified": [{"file": "lib/a.py", "line": 3, "kind": "info", "msg": "Not confirmed."}, {"file": "geom/b.py", "line": 5, "kind": "info", "msg": "Not confirmed."}]}' > "${G}/crosshair.json"
echo '[{"file": "lib/a.py", "line": 4, "first_line": 3, "end_line": 6, "name": "f", "contracts": ["ensure"], "high_risk": false, "opaque": []},
       {"file": "geom/b.py", "line": 6, "first_line": 5, "end_line": 8, "name": "g", "contracts": ["ensure"], "high_risk": true, "opaque": ["shapely"]}]' > "${G}/census.json"
summary "${G}" --gate --tier standard
{ [ "${rc}" -eq 0 ] && grep -q 'warn: 2 contract(s) not confirmed within budget' "${G}/summary.log"; } || fail "standard non-high-risk/opaque: $(cat "${G}/summary.log")"
jq '.[1].opaque = []' "${G}/census.json" > "${G}/c.json" && mv "${G}/c.json" "${G}/census.json"
summary "${G}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: 1 contract(s) on high-risk paths not confirmed' "${G}/summary.log"; } || fail "standard high-risk: $(cat "${G}/summary.log")"
summary "${G}" --gate --tier extreme 2>/dev/null; [ "${rc}" -eq 2 ] || fail "unknown tier must be rejected"

echo "== gate: output that exists but does not parse blocks (fail closed); missing means not run"
H="${TMP}/corrupt"; mkdir -p "${H}"
summary "${H}" --gate
{ [ "${rc}" -eq 0 ] && grep -q '^_Not run._$' "${H}/verify-brief.md"; } || fail "empty art dir: $(cat "${H}/summary.log")"
echo '[{"file": "a.py"' > "${H}/census.json"
summary "${H}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: tool output could not be parsed: census.json' "${H}/summary.log"; } || fail "corrupt census: $(cat "${H}/summary.log")"

echo "== gate: uncontracted high-risk functions warn by default and block with --strict"
summary "${A}"
{ [ "${rc}" -eq 0 ] && grep -q 'warn: 2 changed public function(s) on high-risk paths with no contract' "${A}/summary.log"; } || fail "bare advisory: $(cat "${A}/summary.log")"
summary "${A}" --gate --strict
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: 2 changed public function(s) on high-risk paths with no contract' "${A}/summary.log"; } || fail "bare strict: $(cat "${A}/summary.log")"
grep -q '3 function(s) call into a C extension' "${A}/verify-brief.md" || fail "opaque note missing"
grep -q '| `tests/verify-python/fixtures/census/opaque.py:8` `buffer_metres` | PEP316 |  | shapely |' "${A}/verify-brief.md" || fail "opaque column: $(grep buffer_metres "${A}/verify-brief.md")"
[ "$(j "${A}/summary.json" '.strict')" = "true" ] || fail "strict flag"
summary "${A}" --gate --tier standard
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: 2 changed public function(s) on high-risk paths with no contract' "${A}/summary.log"; } || fail "bare blocks at standard: $(cat "${A}/summary.log")"

echo "== diffbehavior: an equivalent refactor agrees, a behaviour change differs, private functions and methods skipped"
D="${TMP}/refactor"; mkdir -p "${D}/repo" "${D}/art"
cd "${D}/repo"
git init -q && git -c user.name=t -c user.email=t@t commit -q --allow-empty -m root
cp "${FIX}/refactor/base_calc.py" calc.py && git add calc.py && git -c user.name=t -c user.email=t@t commit -q -m base
cp "${FIX}/refactor/head_calc.py" calc.py && git add calc.py && git -c user.name=t -c user.email=t@t commit -q -m head
echo calc.py > "${D}/art/changed-py.txt"
PYTHONPATH="${PWD}" "${PY}" -I "${ACT}/diffbehavior.py" --changed "${D}/art/changed-py.txt" --base HEAD~1 --crosshair "${VERIFY_BIN}/crosshair" --per-condition-timeout 20 --basecopy "${D}/basecopy" --output "${D}/art/diffbehavior.json" > "${D}/art/diff.log"
grep -q '^  2 function(s) compared, 1 differ$' "${D}/art/diff.log" || fail "diff line: $(cat "${D}/art/diff.log")"
[ "$(j "${D}/art/diffbehavior.json" '[.[] | .function + "=" + .verdict] | join(" ")')" = "double=agrees (within budget) total=differs" ] || fail "verdicts: $(cat "${D}/art/diffbehavior.json")"
[ -f "${D}/basecopy/base_calc.py" ] || fail "base copy not written"

echo "== diffbehavior: from a subdirectory (working-directory) the base copy is found; an added file is skipped"
mkdir -p "${D}/repo/svc"
git mv calc.py svc/calc.py && git -c user.name=t -c user.email=t@t commit -q -m move
cp "${FIX}/refactor/head_calc.py" svc/calc.py && sed -i 's/a - b/a * b/' svc/calc.py && echo 'def fresh(x: int) -> int:' > svc/new.py && echo '    return x' >> svc/new.py
git add svc && git -c user.name=t -c user.email=t@t commit -q -m sub
cd svc
printf '%s\n' calc.py new.py > "${D}/art/changed-sub.txt"
PYTHONPATH="${PWD}" "${PY}" -I "${ACT}/diffbehavior.py" --changed "${D}/art/changed-sub.txt" --base HEAD~1 --crosshair "${VERIFY_BIN}/crosshair" --per-condition-timeout 20 --basecopy "${D}/basecopy-sub" --output "${D}/art/diff-sub.json" > "${D}/art/diff-sub.log"
[ "$(j "${D}/art/diff-sub.json" '[.[] | .file + ":" + .function + "=" + .verdict] | join(" ")')" = "calc.py:double=agrees (within budget) calc.py:total=differs" ] || fail "subdirectory: $(cat "${D}/art/diff-sub.json")"
cd "${D}/repo"
mkdir -p "${D}/art/status"; echo 0 > "${D}/art/status/crosshair"; echo '{"counterexamples": [], "unverified": [], "exhausted": []}' > "${D}/art/crosshair.json"; echo '[]' > "${D}/art/census.json"
summary "${D}/art" --gate
{ [ "${rc}" -eq 0 ] && grep -q 'warn: 1 refactored function(s) differ from base on some input' "${D}/art/summary.log"; } || fail "differs is advisory: $(cat "${D}/art/summary.log")"
grep -q '| `calc.py` `total` | differs |' "${D}/art/verify-brief.md" || fail "diff table"
[ "$(j "${D}/art/summary.json" '.diff_differs')" = "1" ] || fail "diff_differs"

echo "== seals: the summary step blocks on results changed after their rung, drops results of rungs that never ran"
S="${TMP}/seal"; mkdir -p "${S}/art/status" "${S}/wd"
# the composite's summary step as written in action.yml (8-space indented run block)
awk '/^    - id: summary$/ {s = 1} s && /^      run: \|$/ {r = 1; next} r && /^    - / {exit} r {sub(/^        /, ""); print}' "${ACT}/action.yml" > "${S}/summary-step.sh"
grep -q 'summary.py' "${S}/summary-step.sh" || fail "summary step not found in action.yml"
seal() { (cd "${S}/art" && sha256sum -- "$@") | sha256sum | cut -c1-64; }
sealstep() {  # <name> [env...]: runs the step with the env the composite passes; sets rc
  : > "${S}/out.txt"; : > "${S}/step-summary.md"
  set +e
  (cd "${S}/wd" && env WD=. ART="${S}/art" TIER=baseline STRICT=false PER_CONDITION=45 THRESHOLD=0 GATE=true \
    PY="${PY}" TRUSTED_PY="$(command -v python3)" GITHUB_ACTION_PATH="${ACT}" GITHUB_OUTPUT="${S}/out.txt" GITHUB_STEP_SUMMARY="${S}/step-summary.md" \
    VERIFIER="$(cat "${ACT}"/*.py "${ACT}/../verify-map/riskglobs.py" | sha256sum | cut -c1-64)" \
    SEAL_CENSUS="" SEAL_MYPY="" SEAL_CROSSHAIR="" SEAL_PROPERTIES="" SEAL_DIFFBEHAVIOR="" SEAL_MUTATION="" "$@" \
    bash -euo pipefail "${S}/summary-step.sh") > "${S}/step.log" 2>&1
  rc=$?
  set -e
}
echo '[]' > "${S}/art/census.json"; echo 0 > "${S}/art/status/mypy"; : > "${S}/art/mypy.txt"
sealstep SEAL_CENSUS="$(seal census.json)" SEAL_MYPY="$(seal status/mypy mypy.txt)"
{ [ "${rc}" -eq 0 ] && grep -q '^clean$' "${S}/art/verify-brief.md"; } || fail "sealed results pass: $(cat "${S}/step.log")"
echo 0 > "${S}/art/status/properties"
sealstep SEAL_CENSUS="$(seal census.json)" SEAL_MYPY="$(seal status/mypy mypy.txt)"
{ [ "${rc}" -eq 0 ] && [ ! -e "${S}/art/status/properties" ]; } || fail "a status for a rung that never ran must be dropped: $(cat "${S}/step.log")"
echo 1 > "${S}/art/status/mypy"; want="$(seal status/mypy mypy.txt)"; echo 0 > "${S}/art/status/mypy"
sealstep SEAL_CENSUS="$(seal census.json)" SEAL_MYPY="${want}"
{ [ "${rc}" -eq 1 ] && jq -e '.fail[0] | test("results changed after their rung ran.*status/mypy")' "${S}/art/gate.json" > /dev/null \
  && grep -q '^blocking=1$' "${S}/out.txt"; } || fail "a status rewritten after its rung must block: $(cat "${S}/step.log")"
sealstep SEAL_CENSUS="$(seal census.json)" SEAL_MYPY="$(seal status/mypy mypy.txt)" VERIFIER=0000
{ [ "${rc}" -eq 1 ] && jq -e '.fail[0] | test("verifier scripts")' "${S}/art/gate.json" > /dev/null; } || fail "a changed verifier must block: $(cat "${S}/step.log")"

echo "== mutation: score over the targeted functions' checked mutants only (fixed results)"
M="${TMP}/mutfix"; mkdir -p "${M}"
cp "${FIX}/mutation/results.txt" "${M}/mutmut-results.txt"; cp "${FIX}/mutation/targets.txt" "${M}/mutmut-targets.txt"
summary "${M}" --gate --tier standard --mutation-threshold 62.5
{ [ "${rc}" -eq 0 ] && [ "$(j "${M}/summary.json" '.mutation_score')" = "62.5" ]; } || fail "score at threshold passes: $(cat "${M}/summary.log")"
grep -q '^Score 62.5%: 4 killed, 2 survived, 1 timed out, 1 with no covering test, of 8 checked mutant(s)' "${M}/verify-brief.md" || fail "brief: $(grep Score "${M}/verify-brief.md")"
grep -q 'warn: 2 surviving mutant(s) in the changed functions' "${M}/summary.log" || fail "survivors warn"
grep -q '^mutation-score=62.5$' "${M}/out.txt" || fail "mutation-score output"
summary "${M}" --gate --tier standard --mutation-threshold 63
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: mutation score 62.5% under the 63.0% threshold' "${M}/summary.log"; } || fail "under threshold blocks: $(cat "${M}/summary.log")"
st "${M}" mutmut-timeouts 2; summary "${M}" --tier standard
grep -q 'warn: mutmut timed out on 2 target(s); the mutation score is partial' "${M}/summary.log" || fail "mutmut timeouts warn"
printf '%s\n' '    pkg.mod.x_changed__mutmut_1: not checked' > "${M}/mutmut-results.txt"; rm "${M}/status/mutmut-timeouts"
summary "${M}" --gate --tier standard --mutation-threshold 50
{ [ "${rc}" -eq 0 ] && [ "$(j "${M}/summary.json" '.mutation_score')" = "null" ]; } || fail "no checked mutants: $(cat "${M}/summary.json")"

echo "== mutation: mutmut smoke run on the example's child()"
E="${TMP}/mut"; mkdir -p "${E}/proj" "${E}/art"
cp -r "${EXAMPLE}/tiles" "${EXAMPLE}/tests" "${EXAMPLE}/pyproject.toml" "${E}/proj/"
cd "${E}/proj"
timeout 300 "${VERIFY_BIN}/mutmut" run 'tiles.quadkey.x_child*' > "${E}/art/mutmut-run.txt" 2>&1 || fail "mutmut run: $(tail -5 "${E}/art/mutmut-run.txt")"
"${VERIFY_BIN}/mutmut" results --all true > "${E}/art/mutmut-results.txt" 2>/dev/null
echo 'tiles.quadkey.x_child*' > "${E}/art/mutmut-targets.txt"
summary "${E}/art" --tier standard
score="$(j "${E}/art/summary.json" '.mutation_score')"
[ "$(jq -n --argjson s "${score}" '$s > 0 and $s <= 100')" = "true" ] || fail "score ${score}"
grep -q 'not checked' "${E}/art/mutmut-results.txt" || fail "expected parent() mutants left unchecked (not in the denominator)"

echo "all verify-python checks passed"
