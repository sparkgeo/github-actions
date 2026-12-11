#!/usr/bin/env bash
# Checks models.py (shared by the tlaplus and alloy composites): spec
# selection (changed specs, a changed .cfg, specs whose covered code changed,
# everything without a changed list, .tla without .cfg skipped), the TLC,
# Apalache and Alloy parsers on recorded violation output, the counterexample
# trace table, `expect` handling, the drift reminder and the gate. The CI job
# runs the tools live on the example and on fixtures/violated. Needs python3
# and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
export GITHUB_WORKSPACE="${ROOT}"  # the scripts read only inside the workspace and temp, as in the action
PY="${ROOT}/.github/actions/tlaplus/models.py"
REC="${HERE}/fixtures/recorded"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }

echo "== select: changed spec, changed cfg, covered code, all, tla without cfg skipped"
S="${TMP}/specs"; mkdir -p "${S}/proto" "${S}/authz"
touch "${S}/proto/Retry.tla" "${S}/proto/Retry.cfg" "${S}/proto/Draft.tla" "${S}/authz/tenancy.als" "${S}/proto/Queue.tla" "${S}/proto/Queue.cfg"
cd "${TMP}"
python3 -I "${PY}" select --specs-dir specs --output all.txt > /dev/null
[ "$(paste -sd, all.txt)" = "specs/authz/tenancy.als,specs/proto/Queue.tla,specs/proto/Retry.tla" ] || fail "all: $(paste -sd, all.txt)"
printf 'specs/proto/Retry.cfg\nsrc/app.py\n' > changed.txt
echo '{"stale_models": [{"model": "specs/authz/*.als", "code": ["src/authz/policy.py"]}]}' > map.json
python3 -I "${PY}" select --specs-dir specs --changed changed.txt --map map.json --output sel.txt --stale-output stale.json > sel.log
[ "$(paste -sd, sel.txt)" = "specs/authz/tenancy.als,specs/proto/Retry.tla" ] || fail "selected: $(paste -sd, sel.txt)"
grep -q '^  2 of 3 spec(s) selected; 1 model(s) whose covered code changed$' sel.log || fail "select line: $(cat sel.log)"
[ "$(j stale.json '.[0].model')" = "specs/authz/*.als" ] || fail "stale.json"

A="${TMP}/art"; mkdir -p "${A}"
echo "== tlc: violated invariant, named actions, state counts"
python3 -I "${PY}" tlc --log "${REC}/tlc-violation.txt" --spec specs/NoDedup.tla --rc 12 --output "${A}/tla-NoDedup.json" > "${A}/tlc.log"
[ "$(j "${A}/tla-NoDedup.json" '[.kind, .violation, (.trace|length), .trace[0].action, .trace[-1].action] | join(",")')" = "invariant,AppliedAtMostOnce,6,Initial predicate,Receive" ] || fail "tlc: $(j "${A}/tla-NoDedup.json" '{kind, violation, n: (.trace|length), a: [.trace[].action]}')"
[ "$(j "${A}/tla-NoDedup.json" '.trace[-1].vars.applied')" = "(k1 :> 2 @@ k2 :> 0)" ] || fail "trace vars"
grep -q '^::error file=specs/NoDedup.tla,title=TLC invariant::AppliedAtMostOnce$' "${A}/tlc.log" || fail "tlc annotation"
echo "Model checking completed. No error has been found." > "${TMP}/ok.txt"
python3 -I "${PY}" tlc --log "${TMP}/ok.txt" --spec specs/Ok.tla --rc 0 --output "${TMP}/tla-ok.json" > /dev/null
[ "$(j "${TMP}/tla-ok.json" '[.kind, .completed] | map(tostring) | join(",")')" = "null,true" ] || fail "tlc ok"
python3 -I "${PY}" tlc --log "${TMP}/ok.txt" --spec specs/Slow.tla --rc 124 --output "${TMP}/tla-slow.json" > /dev/null
[ "$(j "${TMP}/tla-slow.json" '.timeout')" = "true" ] || fail "tlc timeout"

echo "== apalache: a violation"
python3 -I "${PY}" apalache --log "${REC}/apalache-violation.txt" --spec specs/NoDedup.tla --rc 12 --output "${A}/apalache-NoDedup.json" > /dev/null
[ "$(j "${A}/apalache-NoDedup.json" '.outcome + ":" + .detail')" = "violation:State 4: state invariant 1 violated" ] || fail "apalache: $(cat "${A}/apalache-NoDedup.json")"

echo "== alloy: counterexample fails, expect 1 passes, vacuous run fails, instance kept"
python3 -I "${PY}" alloy --receipt "${REC}/alloy-leaky/receipt.json" --spec specs/leaky.als --solutions "${REC}/alloy-leaky" --output "${A}/alloy-leaky.json" > /dev/null
[ "$(j "${A}/alloy-leaky.json" '[.commands[] | .name + "=" + .verdict + ":" + (.failed|tostring)] | join(" ")')" = "NoCrossTenantAccess=counterexample:true KnownFlaw=counterexample:false Impossible=no instance (vacuous):true" ] || fail "alloy: $(j "${A}/alloy-leaky.json" '[.commands[] | {name, verdict, failed}]')"
j "${A}/alloy-leaky.json" '.commands[0].instance' | grep -q '^Command  *NoCrossTenantAccess$' || fail "instance text"

echo "== brief and gate"
cp "${TMP}/stale.json" "${A}/stale.json"
set +e
GITHUB_OUTPUT="${A}/out.txt" python3 -I "${PY}" brief --art "${A}" --gate > "${A}/brief.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 1 ] || fail "gate rc ${rc}"
[ "$(grep -c '^  FAIL: ' "${A}/brief.log")" = "4" ] || fail "fail count: $(cat "${A}/brief.log")"
grep -q 'warn: 1 model(s) whose covered code changed without them' "${A}/brief.log" || fail "stale warning"
grep -q '^| 6 | Receive | `inflight = {<<k1, 2>>}`<br>`applied = (k1 :> 2 @@ k2 :> 0)` |$' "${A}/verify-brief.md" || fail "trace row: $(grep '^| 6' "${A}/verify-brief.md")"
grep -q '^> \*\*Model drift review.\*\* Code a model covers changed but the model did not: `specs/authz/\*.als` covers `src/authz/policy.py`' "${A}/verify-brief.md" || fail "drift note"
grep -q '^````text$' "${A}/verify-brief.md" || fail "alloy instance block"
[ "$(head -n 1 "${A}/verify-brief.md")" = "<!-- verify-models -->" ] || fail "brief marker"
[ "$(j "${A}/summary.json" '[.tool, .tla, .alloy, .apalache] | join(",")')" = "models,1,1,1" ] || fail "summary.json: $(cat "${A}/summary.json")"
[ "$(j "${A}/summary.json" '[has("counterexamples"), has("unverified"), has("bare_high_risk"), has("gate"), has("stale_models")] | any')" = "false" ] || fail "summary.json carries fields it does not own"
[ "$(j "${A}/gate.json" '[.tier, (.fail | length), (.warn | length)] | map(tostring) | join(",")')" = "standard,4,1" ] || fail "gate.json: $(cat "${A}/gate.json")"
grep -q '^blocking=4$' "${A}/out.txt" || fail "outputs"

brief() {  # <art> [args]; sets rc
  set +e
  GITHUB_OUTPUT="$1/out.txt" python3 -I "${PY}" brief --art "$1" "${@:2}" > "$1/brief.log" 2>&1
  rc=$?
  set -e
}

echo "== brief: specs that held pass; nothing in scope passes"
H="${TMP}/held"; mkdir -p "${H}"; cp "${TMP}/tla-ok.json" "${H}/tla-001-Ok.json"; printf 'specs/Ok.tla\n' > "${H}/tla-specs.txt"
brief "${H}" --gate
{ [ "${rc}" -eq 0 ] && grep -q '^tla=0$' "${H}/out.txt" && grep -q '^blocking=0$' "${H}/out.txt" && [ "$(j "${H}/gate.json" '.fail | length')" = "0" ]; } || fail "held: $(cat "${H}/brief.log")"
E="${TMP}/empty"; mkdir -p "${E}"
brief "${E}" --gate
{ [ "${rc}" -eq 0 ] && grep -q '^tla=$' "${E}/out.txt" && grep -q 'No TLA+ or Alloy spec in scope' "${E}/verify-brief.md"; } || fail "empty scope: $(cat "${E}/brief.log")"

echo "== brief: a listed spec with no result, a scope error or an unreadable result blocks; no .cfg warns"
N="${TMP}/noresult"; mkdir -p "${N}"; printf 'specs/Ok.tla\nspecs/Gone.tla\nspecs/Draft.tla\n' > "${N}/tla-specs.txt"; printf 'specs/Draft.tla\n' > "${N}/skipped.txt"
cp "${TMP}/tla-ok.json" "${N}/tla-001-Ok.json"; printf 'specs/m.als\n' > "${N}/als-specs.txt"
brief "${N}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no result for specs/Gone.tla, specs/m.als: the check step did not finish' "${N}/brief.log" \
  && grep -q 'warn: 1 .tla spec(s) with no sibling .cfg, not checked: specs/Draft.tla' "${N}/brief.log" \
  && [ "$(j "${N}/summary.json" '[.tla, .alloy] | map(tostring) | join(",")')" = "1,1" ]; } || fail "no result: $(cat "${N}/brief.log")"
X="${TMP}/scope"; mkdir -p "${X}"; printf 'specs/x.tla: no such file\n' > "${X}/scope-error.txt"
brief "${X}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: scope: specs/x.tla: no such file' "${X}/brief.log"; } || fail "scope error: $(cat "${X}/brief.log")"
U="${TMP}/unreadable"; mkdir -p "${U}"; printf '{"spec": "specs/a.tla", "kind"' > "${U}/tla-001-a.json"
brief "${U}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) tla-001-a.json' "${U}/brief.log"; } || fail "unreadable: $(cat "${U}/brief.log")"

echo "== escaping: TLA+ records (|->) and newlines stay inside their cell and annotation"
R="${TMP}/esc"; mkdir -p "${R}"
cat > "${R}/log.txt" <<'LOG'
Error: Invariant Safe is violated.
Error: The behavior up to this point is:
State 1: <Initial predicate>
/\ m = [a |-> 1]

State 2: <Step line 9, col 3 to line 9, col 20 of module X>
/\ m = [a |-> 2]

4 states generated, 2 distinct states found, 0 states left on queue.
LOG
python3 -I "${PY}" tlc --log "${R}/log.txt" --spec 'specs/a,b:c.tla' --rc 12 --output "${R}/tla-001-x.json" > "${R}/tlc.log"
grep -q '^::error file=specs/a%2Cb%3Ac.tla,title=TLC invariant::Safe$' "${R}/tlc.log" || fail "annotation escaping: $(cat "${R}/tlc.log")"
brief "${R}"
grep -q '^| 2 | Step | `m = \[a \\|-> 2\]` |$' "${R}/verify-brief.md" || fail "cell escaping: $(grep '^| 2' "${R}/verify-brief.md")"

echo "== select: shared globs, helper modules, a missing specs-dir, unrelated changes"
cd "${TMP}"
mkdir -p specs/deep/q; touch specs/deep/q/Q.tla specs/deep/q/Q.cfg specs/proto/Common.tla specs/proto/other.als
printf 'README.md\n' > c0.txt; echo '{"stale_models": []}' > m0.json
python3 -I "${PY}" select --specs-dir specs --changed c0.txt --map m0.json --output s0.txt > /dev/null
[ ! -s s0.txt ] || fail "unrelated change selected: $(paste -sd, s0.txt)"
echo '{"stale_models": [{"model": "/specs/deep", "code": ["x"]}, {"model": "specs/authz/*.als", "code": ["y"]}]}' > m1.json
python3 -I "${PY}" select --specs-dir specs --changed c0.txt --map m1.json --output s1.txt > /dev/null
[ "$(paste -sd, s1.txt)" = "specs/authz/tenancy.als,specs/deep/q/Q.tla" ] || fail "shared glob (anchored dir, no other .als): $(paste -sd, s1.txt)"
printf 'specs/proto/Common.tla\n' > c2.txt
python3 -I "${PY}" select --specs-dir specs --changed c2.txt --map m0.json --output s2.txt > s2.log
{ grep -qx 'specs/proto/Common.tla' s2.txt && grep -qx 'specs/deep/q/Q.tla' s2.txt && grep -q 'checking every spec' s2.log; } || fail "helper module: $(paste -sd, s2.txt)"
printf 'other/X.tla\n' > c3.txt
python3 -I "${PY}" select --specs-dir specs --changed c3.txt --map m0.json --output s3.txt > s3.log
grep -q '^::warning title=verify-models::other/X.tla changed but is outside specs-dir specs/' s3.log || fail "outside warning: $(cat s3.log)"
set +e; python3 -I "${PY}" select --specs-dir nope --output s4.txt > s4.log; rc=$?; set -e
{ [ "${rc}" -eq 2 ] && grep -q 'specs-dir nope/ does not exist' s4.log; } || fail "missing specs-dir rc ${rc}"

echo "== tlc: a log cut at the capture limit is an error; a huge trace is bounded"
printf 'Model checking completed. No error has been found.\n' > "${A}/cut.txt"
python3 -I "${PY}" tlc --log "${A}/cut.txt" --spec specs/Big.tla --rc 0 --truncated 16777216 --output "${A}/tla-cut.json" > /dev/null
[ "$(j "${A}/tla-cut.json" '.kind')" = "error" ] || fail "truncated log must be an error: $(cat "${A}/tla-cut.json")"
python3 - "${A}/big.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as fh:
    fh.write("Error: Invariant Inv is violated.\nError: The behavior up to this point is:\n")
    for i in range(1, 2001):
        fh.write(f"State {i}: <Next line 3, col 1 to line 4, col 2 of module Big>\n")
        fh.write("".join(f"/\\ v{k} = {'x' * 5000}\n" for k in range(300)))
    fh.write("2001 states generated, 2001 distinct states found, 0 states left on queue.\n")
PY
python3 -I "${PY}" tlc --log "${A}/big.txt" --spec specs/Big.tla --rc 12 --output "${A}/tla-big.json" > /dev/null
[ "$(j "${A}/tla-big.json" '[(.trace | length), .trace_dropped, (.trace[0].vars | length), (.trace[0].vars.v0 | length), .violation] | join(",")')" = "500,1500,200,2000,Inv" ] \
  || fail "bounded trace: $(j "${A}/tla-big.json" '{n: (.trace | length), d: .trace_dropped}')"

echo "== tlc: deadlock, temporal property with a loop back, parse error, empty log; single-variable and wrapped values"
T="${TMP}/tlc2"; mkdir -p "${T}"
cat > "${T}/dead.txt" <<'LOG'
Error: Deadlock reached.
Error: The behavior up to this point is:
State 1: <Initial predicate>
x = 0

State 2: <Step line 5, col 3 to line 5, col 20 of module D>
x = 1

LOG
python3 -I "${PY}" tlc --log "${T}/dead.txt" --spec specs/D.tla --rc 11 --output "${T}/d.json" > /dev/null
[ "$(j "${T}/d.json" '[.kind, .trace[-1].vars.x] | join(",")')" = "deadlock,1" ] || fail "deadlock: $(cat "${T}/d.json")"
cat > "${T}/live.txt" <<'LOG'
Error: Temporal properties were violated.
Error: The following behavior constitutes a counter-example:
State 1: <Initial predicate>
/\ x = 0
/\ s = { a,
         b }

State 2: <Step line 5, col 3 to line 5, col 20 of module L>
/\ x = 1
/\ s = {a}

Back to state 1: <Step line 5, col 3 to line 5, col 20 of module L>

LOG
python3 -I "${PY}" tlc --log "${T}/live.txt" --spec specs/L.tla --rc 13 --output "${T}/l.json" > /dev/null
[ "$(j "${T}/l.json" '.kind')" = "property" ] || fail "temporal: $(cat "${T}/l.json")"
[ "$(j "${T}/l.json" '.trace[0].vars.s')" = "{ a, b }" ] || fail "wrapped value: $(j "${T}/l.json" '.trace[0].vars')"
printf 'Error: Parsing or semantic analysis failed.\n' > "${T}/parse.txt"; : > "${T}/empty.txt"
python3 -I "${PY}" tlc --log "${T}/parse.txt" --spec specs/P.tla --rc 255 --output "${T}/tla-001-P.json" > /dev/null
python3 -I "${PY}" tlc --log "${T}/empty.txt" --spec specs/E.tla --rc 1 --output "${T}/tla-002-E.json" > /dev/null
cp "${TMP}/tla-slow.json" "${T}/tla-003-Slow.json"
brief "${T}" --gate
{ [ "${rc}" -eq 1 ] && [ "$(j "${T}/tla-001-P.json" .kind)" = "error" ] && [ "$(j "${T}/tla-002-E.json" .kind)" = "error" ] \
  && grep -q 'FAIL: TLC did not finish specs/Slow.tla within the time limit' "${T}/brief.log"; } || fail "tlc errors: $(cat "${T}/brief.log")"

echo "== apalache: only NoError passes"
AP="${TMP}/ap"; mkdir -p "${AP}"
printf 'The outcome is: NoError\n' > "${AP}/ok.txt"; printf 'Checker has found no error\n' > "${AP}/odd.txt"
python3 -I "${PY}" apalache --log "${AP}/ok.txt" --spec specs/A.tla --rc 0 --output "${AP}/apalache-001-A.json" > /dev/null
python3 -I "${PY}" apalache --log "${AP}/odd.txt" --spec specs/B.tla --rc 0 --output "${AP}/apalache-002-B.json" > "${AP}/odd.log"
[ "$(j "${AP}/apalache-001-A.json" .outcome),$(j "${AP}/apalache-002-B.json" .outcome)" = "NoError,error" ] || fail "apalache outcomes"
grep -q '^::error file=specs/B.tla,title=Apalache' "${AP}/odd.log" || fail "apalache rc 0 without NoError must annotate"
printf 'specs/A.tla\nspecs/B.tla\nspecs/C.tla\n' > "${AP}/apalache-specs.txt"
brief "${AP}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: Apalache error in specs/B.tla' "${AP}/brief.log" && grep -q 'FAIL: no Apalache result for specs/C.tla' "${AP}/brief.log" \
  && [ "$(j "${AP}/summary.json" '[.tla, .apalache, .alloy] | map(tostring) | join(",")')" = "null,1,null" ]; } || fail "apalache brief: $(cat "${AP}/brief.log")"

echo "== alloy: every expect outcome, and a receipt from a run that did not exit 0"
AL="${TMP}/al"; mkdir -p "${AL}"
jq '.commands.KnownFlaw.solution = [] | .commands.Impossible.expects = 0 | .commands.Impossible.solution = [{"instances": [{}]}] | .commands.Free = {type: "run", source: "run Free", expects: -1, solution: [{"instances": [{}]}]}' \
  "${REC}/alloy-leaky/receipt.json" > "${AL}/receipt.json"
python3 -I "${PY}" alloy --receipt "${AL}/receipt.json" --spec specs/v.als --solutions "${AL}" --rc 124 --output "${AL}/v.json" > /dev/null
[ "$(j "${AL}/v.json" '[.commands[] | .name + "=" + (.failed|tostring)] | join(" ")')" = "NoCrossTenantAccess=true KnownFlaw=true Impossible=true Free=false (model)=true" ] || fail "alloy expects: $(j "${AL}/v.json" '[.commands[] | {name, verdict, failed}]')"

echo "== brief: summary nulls for tools that did not run; a missing selection blocks"
[ "$(j "${H}/summary.json" '[.tla, .apalache, .alloy] | map(tostring) | join(",")')" = "0,null,null" ] || fail "held summary: $(cat "${H}/summary.json")"
M2="${TMP}/nosel"; mkdir -p "${M2}"
brief "${M2}" --gate --expect-selection
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: spec selection did not run' "${M2}/brief.log"; } || fail "no selection: $(cat "${M2}/brief.log")"
W2="${TMP}/want"; mkdir -p "${W2}"; printf 'specs/m.als\n' > "${W2}/specs.txt"
brief "${W2}" --gate --expect-selection
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no result for specs/m.als' "${W2}/brief.log"; } || fail "selected spec, no tool output: $(cat "${W2}/brief.log")"

echo "== brief: long traces keep the last state; oversized details are dropped to fit a comment"
L2="${TMP}/long"; mkdir -p "${L2}"
python3 - "${L2}/tla-001-L.json" <<'PY'
import json, sys
trace = [{"n": i + 1, "action": "Step", "vars": {"x": str(i), **{f"p{v}": "y" * 70 + str(i) for v in range(4)}}} for i in range(400)]
json.dump({"spec": "specs/L.tla", "kind": "invariant", "violation": "Inv", "timeout": False, "distinct": 1, "trace": trace}, open(sys.argv[1], "w"))
PY
for k in 2 3 4 5 6 7 8 9; do sed "s#specs/L.tla#specs/L${k}.tla#" "${L2}/tla-001-L.json" > "${L2}/tla-00${k}-L.json"; done
brief "${L2}"
{ grep -q '^| 400 | Step |' "${L2}/verify-brief.md" && grep -q 'state(s) omitted' "${L2}/verify-brief.md" \
  && grep -q "left out to fit GitHub's comment limit" "${L2}/verify-brief.md" && [ "$(wc -c < "${L2}/verify-brief.md")" -lt 65536 ]; } || fail "long brief: $(wc -c < "${L2}/verify-brief.md")"

echo "== escaping: a backtick in a PR-controlled path cannot close the code span"
B2="${TMP}/tick"; mkdir -p "${B2}"; printf 'specs/a`@team.tla\n' > "${B2}/skipped.txt"
brief "${B2}"
grep -q "^Skipped (no sibling \`.cfg\`): \`specs/a'@team.tla\`\$" "${B2}/verify-brief.md" || fail "backtick: $(grep Skipped "${B2}/verify-brief.md")"

echo "all model checks passed"
