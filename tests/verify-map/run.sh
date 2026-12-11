#!/usr/bin/env bash
# Checks the verify-map composite's check.py: resolution of changed files to
# the example map (longest glob wins, tool inferred), the HIGH_RISK_GLOBS
# fallback without a map, high-risk paths with no rung (advisory and strict),
# the covers warning, the PR body table presence (advisory and required), and
# schema errors. Needs python3 with PyYAML and jsonschema (VERIFY_PYTHON; a
# venv is created here when unset) and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
CHECK="${ROOT}/.github/actions/verify-map/check.py"
SCHEMA="${ROOT}/policies/verification/verify.schema.json"
FIX="${HERE}/fixtures"
EXAMPLE="${ROOT}/docs/examples/verify.yml"  # the documented example is the test map
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

if [ -z "${VERIFY_PYTHON:-}" ]; then
  python3 -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -m pip install --quiet --disable-pip-version-check -r "${ROOT}/.github/actions/verify-map/requirements.txt"
  VERIFY_PYTHON="${TMP}/env/bin/python"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <changed> <map> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_WORKSPACE="${ROOT}" GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    "${VERIFY_PYTHON}" -I "${CHECK}" --changed "$2" --map "$3" --schema "${SCHEMA}" --output "${TMP}/$1.json" "${@:4}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
j() { jq -r "$2" "${TMP}/$1.json"; }

echo "== example map: tiles mapped high with three rungs, handler low, queue worker unmapped, README nothing"
run map "${FIX}/changed-mapped.txt" "${EXAMPLE}"
[ "${rc}" -eq 0 ] || fail "map rc ${rc}: $(cat "${TMP}/map.log")"
[ "$(j map '.files["src/tiles/quadkey.py"] | .risk + "|" + (.rungs | join(",")) + "|" + .tool')" = "high|contracts,symbolic,properties|python" ] || fail "tiles entry: $(j map '.files["src/tiles/quadkey.py"]')"
[ "$(j map '.files["src/api/handlers/upload.py"] | .risk + "|" + (.rungs | join(","))')" = "low|boundary-contracts" ] || fail "handler entry"
{ [ "$(j map '.files["internal/queue/worker.go"] | .mapped')" = "false" ] && [ "$(j map '.files["internal/queue/worker.go"].tool')" = "go" ]; } || fail "unmapped go file"
[ "$(j map '.mapped | join(",")')" = "src/api/handlers/upload.py,src/tiles/quadkey.py" ] || fail "mapped list"
[ "$(j map '.by_tool.python | join(",")')" = "src/api/handlers/upload.py,src/tiles/quadkey.py" ] || fail "by_tool"
[ "$(j map '.fallback')" = "false" ] || fail "fallback flag"
grep -q '^## Verification map: 4 changed file(s), 2 on mapped paths, 0 high-risk with no rung$' "${TMP}/map.summary" || fail "summary: $(head -1 "${TMP}/map.summary")"
[ "$(grep '^mapped-count=' "${TMP}/map.out" | cut -d= -f2)" = "2" ] || fail "mapped-count output"

echo "== implementation under a model's covers changed without the model: advisory"
run covers "${FIX}/changed-mapped.txt" "${EXAMPLE}"
grep -q '^::warning title=verify-map::internal/queue/worker.go changed but the model specs/retry.tla did not' "${TMP}/covers.log" || fail "covers warning: $(grep warning "${TMP}/covers.log")"
[ "$(j covers '.stale_models | map(.model + "<-" + (.code | join("+"))) | join(",")')" = "specs/retry.tla<-internal/queue/worker.go" ] || fail "stale_models: $(j covers .stale_models)"
run model "${FIX}/changed-model.txt" "${EXAMPLE}"
[ "${rc}" -eq 0 ] || fail "model rc ${rc}: $(cat "${TMP}/model.log")"
[ "$(j model '.mapped | index("specs/retry.tla") != null')" = "true" ] || fail "model file mapped"
[ "$(j model '.stale_models | length')" = "0" ] || fail "no stale model when the model changed too"
! grep -q 'changed but the model' "${TMP}/model.log" || fail "no covers warning when the model changed too"

echo "== no verify.yml: HIGH_RISK_GLOBS fallback; auth path is high with no rung; strict fails"
run fb "${FIX}/changed-fallback.txt" "${TMP}/absent.yml"
[ "${rc}" -eq 0 ] || fail "fallback rc ${rc}: $(cat "${TMP}/fb.log")"
[ "$(j fb '.fallback')" = "true" ] || fail "fallback true"
[ "$(j fb '.bare_high_risk | join(",")')" = "lib/auth/session.py" ] || fail "bare high risk: $(j fb .bare_high_risk)"
grep -q '^::warning title=verify-map::lib/auth/session.py: high-risk path with no rung in the HIGH_RISK_GLOBS fallback (no verify.yml)' "${TMP}/fb.log" || fail "fallback warning"
grep -q 'HIGH_RISK_GLOBS fallback' "${TMP}/fb.summary" || fail "fallback note in summary"
run fbs "${FIX}/changed-fallback.txt" "${TMP}/absent.yml" --strict-high-risk
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=verify-map::lib/auth/session.py' "${TMP}/fbs.log"; } || fail "strict high risk"
run custom "${FIX}/changed-fallback.txt" "${TMP}/absent.yml" --high-risk-globs "docs/**"
[ "$(j custom '.bare_high_risk | join(",")')" = "docs/guide.md" ] || fail "custom globs"

echo "== PR body table: filled passes; placeholder-only is missing (advisory, then required)"
run tbl "${FIX}/changed-mapped.txt" "${EXAMPLE}" --pr-body "${FIX}/body-table.md" --require-table
{ [ "${rc}" -eq 0 ] && [ "$(j tbl '.table_rows')" = "1" ]; } || fail "filled table: $(cat "${TMP}/tbl.log")"
run empty "${FIX}/changed-mapped.txt" "${EXAMPLE}" --pr-body "${FIX}/body-empty.md"
{ [ "${rc}" -eq 0 ] && grep -q '^::warning title=verify-map::2 mapped path(s) changed but the PR body.s "## Verification" table is missing or empty' "${TMP}/empty.log"; } || fail "empty table advisory"
run req "${FIX}/changed-mapped.txt" "${EXAMPLE}" --pr-body "${FIX}/body-empty.md" --require-table
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=verify-map::2 mapped path(s) changed' "${TMP}/req.log"; } || fail "required table"
run nomap "${FIX}/changed-fallback.txt" "${EXAMPLE}" --pr-body "${FIX}/body-empty.md" --require-table
[ "${rc}" -eq 0 ] || fail "no mapped path changed: the table is not required"

echo "== schema errors always fail"
run bad "${FIX}/changed-mapped.txt" "${FIX}/bad.yml"
[ "${rc}" -eq 1 ] || fail "bad map rc ${rc}"
for needle in "paths/0/risk: 'extreme' is not one of" "paths/0/rungs/0: 'magic' is not one of" "paths/1: 'glob' is a required property" "Additional properties are not allowed ('extra' was unexpected)"; do
  grep -q "$needle" "${TMP}/bad.log" || fail "schema error missing: $needle; got: $(jq -c .errors "${TMP}/bad.json")"
done

echo "== longest glob wins; glob edges; map high_risk_globs; strict in map mode"
run ov "${FIX}/changed-overlap.txt" "${FIX}/overlap.yml"
[ "${rc}" -eq 0 ] || fail "overlap rc ${rc}: $(cat "${TMP}/ov.log")"
[ "$(j ov '.files["src/tiles/quadkey.py"].glob')" = "src/tiles/**" ] || fail "longest glob must win: $(j ov '.files["src/tiles/quadkey.py"]')"
[ "$(j ov '.files["src/api/x.py"].glob')" = "src/**" ] || fail "broad glob"
[ "$(j ov '.files["proofs/a/b/x.lean"].mapped')" = "true" ] || fail "**/ spans directories"
[ "$(j ov '.files["proofs/x.lean"].mapped')" = "true" ] || fail "**/ matches zero directories"
[ "$(j ov '.files["verified/x.dfy"].mapped')" = "true" ] || fail "* within a segment"
[ "$(j ov '.files["verified/sub/x.dfy"].mapped')" = "false" ] || fail "* must not cross /"
[ "$(j ov '.bare_high_risk | join(",")')" = "docs/guide.md,lib/auth/session.py" ] || fail "map high_risk_globs add to the fallback: $(j ov .bare_high_risk)"
[ "$(j ov '.by_rung.lean | join(",")')" = "proofs/a/b/x.lean,proofs/x.lean" ] || fail "by_rung: $(j ov .by_rung)"
[ "$(j ov '.version')" = "1" ] || fail "verify-map.json version"
run ovs "${FIX}/changed-overlap.txt" "${FIX}/overlap.yml" --strict-high-risk
{ [ "${rc}" -eq 1 ] && grep -q "^::error title=verify-map::docs/guide.md: high-risk path with no rung in ${FIX}/overlap.yml" "${TMP}/ovs.log"; } || fail "strict in map mode: $(cat "${TMP}/ovs.log")"
run nofb "${FIX}/changed-fallback.txt" "${FIX}/no-fallback.yml"
[ "$(j nofb '.bare_high_risk | join(",")')" = "lib/auth/session.py" ] || fail "high_risk_globs: [] must not turn the trusted floor off: $(j nofb .bare_high_risk)"

echo "== a pull request's verify.yml cannot downgrade a high-risk path"
cat > "${TMP}/downgrade.yml" <<'YML'
version: 1
paths:
  - glob: "lib/auth/**"
    risk: low
    rungs: [boundary-contracts]
  - glob: "lib/**"
    risk: medium
YML
printf '%s\n' lib/auth/session.py lib/billing/charge.py lib/api/x.py > "${TMP}/downgrade.txt"
run dg "${TMP}/downgrade.txt" "${TMP}/downgrade.yml"
[ "$(j dg '[.files["lib/auth/session.py"].risk, .files["lib/billing/charge.py"].risk, .files["lib/api/x.py"].risk] | join(",")')" = "high,high,medium" ] || fail "downgrade: $(j dg .files)"
[ "$(j dg '.bare_high_risk | join(",")')" = "lib/billing/charge.py" ] || fail "downgraded path without a rung must be bare high risk: $(j dg .bare_high_risk)"
run dgc "${TMP}/downgrade.txt" "${TMP}/downgrade.yml" --high-risk-globs "lib/api/**"
[ "$(j dgc '[.files["lib/auth/session.py"].risk, .files["lib/api/x.py"].risk] | join(",")')" = "low,high" ] || fail "the caller's globs are the floor: $(j dgc .files)"
ln -s /etc/hostname "${TMP}/outside.yml"
run out "${FIX}/changed-mapped.txt" "${TMP}/outside.yml"
{ [ "${rc}" -ne 0 ] && grep -q 'outside the workspace' "${TMP}/out.log"; } || fail "a map outside the workspace must be refused: $(cat "${TMP}/out.log")"

echo "== glob directory semantics"
"${VERIFY_PYTHON}" -I - "$(dirname "${CHECK}")" <<'PY' || fail "glob directory semantics"
import sys
sys.path.insert(0, sys.argv[1])
from check import glob_match
cases = [("src/tiles/a.py", "src/tiles/", True), ("src/tiles/a.py", "src/tiles", True),
         ("app/secrets/kms.py", "**/*secret*", True), ("src/a.py", "/src/**", True),
         ("lib/src/a.py", "/src/**", False), ("lib/src/a.py", "src", True), ("src/tiles2/a.py", "src/tiles", False),
         ("verified/sub/x.dfy", "verified/*.dfy", False), ("src", "src/**", True)]
bad = [c for c in cases if glob_match(c[0], c[1]) is not c[2]]
assert not bad, bad
PY
echo "== every fallback glob flags a path"
GLOBS_PY="$(dirname "${CHECK}")/riskglobs.py"
python3 - "${GLOBS_PY}" > "${TMP}/fallback-paths.txt" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
globs = " ".join(re.findall(r'"([^"]*)"', src[src.index("HIGH_RISK_GLOBS = ("):src.index(")", src.index("HIGH_RISK_GLOBS = ("))])).split()
for g in globs:  # one concrete path per glob
    print("pkg/" + g.replace("**/", "").replace("/**", "/x.py").replace("*", "a"))
PY
[ "$(wc -l < "${TMP}/fallback-paths.txt")" -eq 19 ] || fail "expected 19 fallback globs, got $(wc -l < "${TMP}/fallback-paths.txt")"
run allfb "${TMP}/fallback-paths.txt" "${TMP}/absent.yml"
[ "$(j allfb '.bare_high_risk | length')" = "19" ] || fail "each fallback glob must flag its path: $(j allfb '[.files | to_entries[] | select(.value.risk != "high") | .key]')"
docs="$(sed -n '/^\*\*\/auth\/\*\*/,/quadkey\*$/p' "${ROOT}/docs/verification.md" | tr -s ' \n' ' ' | sed 's/ $//')"
code="$(python3 -c 'import re,sys; s=open(sys.argv[1]).read(); i=s.index("HIGH_RISK_GLOBS = ("); print(" ".join(" ".join(re.findall(r"\"([^\"]*)\"", s[i:s.index(")", i)])).split()))' "${GLOBS_PY}")"
[ "${docs}" = "${code}" ] || fail "docs/verification.md fallback globs differ from riskglobs.py"

echo "== a broken map always fails"
run nyaml "${FIX}/changed-mapped.txt" "${FIX}/not-yaml.yml"
{ [ "${rc}" -eq 1 ] && grep -q 'not valid YAML' "${TMP}/nyaml.log"; } || fail "invalid YAML: $(cat "${TMP}/nyaml.log")"
run lst "${FIX}/changed-mapped.txt" "${FIX}/list.yml"
{ [ "${rc}" -eq 1 ] && grep -q 'must be a mapping with a paths list, not list' "${TMP}/lst.log"; } || fail "list map: $(cat "${TMP}/lst.log")"
set +e
GITHUB_WORKSPACE="${ROOT}" "${VERIFY_PYTHON}" -I "${CHECK}" --changed "${FIX}/changed-mapped.txt" --map "${EXAMPLE}" --schema "${TMP}/no-schema.json" > "${TMP}/nos.log" 2>&1
rc=$?
set -e
{ [ "${rc}" -eq 1 ] && grep -q 'not found;.*was not validated' "${TMP}/nos.log"; } || fail "missing schema must fail"
[ "$(grep '^error-count=' "${TMP}/bad.out" | cut -d= -f2)" -gt 0 ] || fail "error-count output for a bad map"

echo "== PR body table shapes"
body() { printf '%s\n' "## Summary" "" "x" "" "$@" > "${TMP}/body.md"; run tb "${FIX}/changed-mapped.txt" "${EXAMPLE}" --pr-body "${TMP}/body.md"; j tb '.table_rows'; }
H='| Acceptance criterion | Covered by | Where |'; S='|---|---|---|'
[ "$(body "## Verification" "" "${H}" "${S}")" = "0" ] || fail "header-only table"
# shellcheck disable=SC2016  # the backticks are literal markdown in the PR body rows
{
[ "$(body "## Verification" "" "${H}" "${S}" '| -180 longitude wraps | property `test_wrap` | `geo.py:3` |')" = "1" ] || fail "a criterion starting with - is a row"
[ "$(body "## Verification" "" "${H}" "${S}" '| tbd | contract | `a.py:1` |')" = "0" ] || fail "tbd criterion"
[ "$(body "## Verification" "" "${H}" "${S}" '| zoom 0 | contract / property / fuzz target / Dafny lemma / TLA+ invariant / Lean theorem | `path:line` |')" = "0" ] || fail "template row with only the criterion filled"
[ "$(body "## Verification" "" "${H}" "${S}" '| zoom 0 | contract `enc` | `path:line` |')" = "0" ] || fail "placeholder location"
[ "$(body "## verification" "" "${H}" "${S}" '| zoom 0 | contract `enc` | `q.py:1` |')" = "1" ] || fail "heading case"
[ "$(body "## Verification" "" "## Notes" "${H}" "${S}" '| zoom 0 | contract `enc` | `q.py:1` |')" = "0" ] || fail "a table after the next heading"
[ "$(body "No heading here")" = "0" ] || fail "no Verification heading"
}
: > "${TMP}/empty-body.md"
run eb "${FIX}/changed-mapped.txt" "${EXAMPLE}" --pr-body "${TMP}/empty-body.md" --require-table
[ "${rc}" -eq 1 ] || fail "an empty PR body fails require-table"

echo "== inputs step: changed names come as NUL records, unquoted; a name with a control character fails"
R="${TMP}/names"; mkdir -p "${R}"
awk '/^    - id: inputs$/ {s = 1} s && /^      run: \|$/ {r = 1; next} r && /^    - / {exit} r {sub(/^        /, ""); print}' "${ROOT}/.github/actions/verify-map/action.yml" > "${TMP}/inputs-step.sh"
(cd "${R}" && git init -q && mkdir -p lib/auth && touch 'lib/auth/a b.py' $'lib/auth/n\303\257ve.py' 'lib/auth/q"x.py' && git add -A)
istep() { (cd "${R}" && RUNNER_TEMP="${TMP}/rt-$1" CHANGED="" BODY="" PR_BODY="" PR_NUMBER="" PR_BASE_SHA="" PR_HEAD_SHA="" \
  GITHUB_OUTPUT="${TMP}/inputs-$1.out" bash -euo pipefail "${TMP}/inputs-step.sh") > "${TMP}/inputs-$1.log" 2>&1; }
istep ok || fail "inputs step: $(cat "${TMP}/inputs-ok.log")"
[ "$(LC_ALL=C sort "${TMP}/rt-ok/verify-map/changed.txt" | paste -sd '|')" = "lib/auth/a b.py|lib/auth/nïve.py|lib/auth/q\"x.py" ] || fail "decoded names: $(cat "${TMP}/rt-ok/verify-map/changed.txt")"
run names "${TMP}/rt-ok/verify-map/changed.txt" "${TMP}/absent.yml"
[ "$(j names '.bare_high_risk | length')" = "3" ] || fail "every odd name is still high risk: $(j names .files)"
(cd "${R}" && touch $'lib/auth/nl\nx.py' && git add -A)
! istep nl || fail "a name with a newline must fail the step"
grep -q '^::error title=verify-map::a changed path has a control character' "${TMP}/inputs-nl.log" || fail "control character message: $(cat "${TMP}/inputs-nl.log")"

echo "== summary.schema.json accepts partial summaries"
"${VERIFY_PYTHON}" -I - "${ROOT}/policies/verification/summary.schema.json" <<'PY' || fail "summary schema"
import json, sys
from jsonschema import Draft202012Validator
v = Draft202012Validator(json.load(open(sys.argv[1])))
ok = [{"tool": "python", "strict": False, "counterexamples": 0, "unverified": 2, "bare_high_risk": 1, "go_vet": None},
      {"tool": "go", "strict": True, "go_vet": 0, "go_crashers": 0, "counterexamples": None},
      {"tool": "lean", "strict": False, "lean": "success"}]
bad = [{"strict": False}, {"tool": "go", "strict": False, "counterexamples": "0"}, {"tool": "lean", "strict": False, "lean": "passed"}]
assert all(v.is_valid(d) for d in ok), [list(v.iter_errors(d)) for d in ok]
assert not any(v.is_valid(d) for d in bad)
PY

echo "all verify-map checks passed"
