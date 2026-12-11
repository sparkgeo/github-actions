#!/usr/bin/env bash
# Checks lean.py (shared by the lean and kani composites) on recorded output:
# lake build --wfail passing, failing on a sorry and failing on a false
# statement; cargo kani with one verified and one failing harness; the brief
# and the gate. The CI job runs Lean and Kani live on the same fixtures and
# the Mathlib example. Needs python3 and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
PY="${ROOT}/.github/actions/lean/lean.py"
LOGS="${HERE}/fixtures/logs"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }
brief() {  # <art> ; sets rc
  set +e
  GITHUB_OUTPUT="$1/out.txt" python3 -I "${PY}" brief --art "$1" --gate > "$1/brief.log" 2>&1
  rc=$?
  set -e
}

echo "== lean: a passing build"
A="${TMP}/ok"; mkdir -p "${A}"
python3 -I "${PY}" lean --log "${LOGS}/ok.txt" --rc 0 --root tests/verify-lean/fixtures/ok/ --output "${A}/lean.json" > /dev/null
[ "$(j "${A}/lean.json" '.outcome + ":" + (.issues | length | tostring)')" = "success:0" ] || fail "ok: $(cat "${A}/lean.json")"
brief "${A}"
{ [ "${rc}" -eq 0 ] && grep -q '^`lake build --wfail`: proven (0 error(s), 0 unfinished proof(s))$' "${A}/verify-brief.md"; } || fail "ok brief: $(cat "${A}/verify-brief.md")"
[ "$(j "${A}/summary.json" '[.tool, .lean, (.kani // "null")] | join(",")')" = "lean,success,null" ] || fail "ok summary"
[ "$(head -n 1 "${A}/verify-brief.md")" = "<!-- verify-lean -->" ] || fail "brief marker"
[ "$(j "${A}/summary.json" '[has("counterexamples"), has("unverified"), has("bare_high_risk"), has("gate")] | any')" = "false" ] || fail "summary.json carries fields it does not own"
[ "$(j "${A}/gate.json" '[.tier, (.fail | length), (.warn | length)] | map(tostring) | join(",")')" = "standard,0,0" ] || fail "gate.json"

echo "== lean: sorry fails under --wfail and is reported as an unfinished proof"
B="${TMP}/sorry"; mkdir -p "${B}"
python3 -I "${PY}" lean --log "${LOGS}/sorry.txt" --rc 1 --root tests/verify-lean/fixtures/sorry/ --output "${B}/lean.json" > "${B}/parse.log"
[ "$(j "${B}/lean.json" '.issues | map(.kind + "@" + .file + ":" + (.line|tostring)) | join(",")')" = "sorry@tests/verify-lean/fixtures/sorry/Fixture.lean:2" ] || fail "sorry: $(cat "${B}/lean.json")"
grep -q '^::error file=tests/verify-lean/fixtures/sorry/Fixture.lean,line=2,col=8,title=unfinished proof (sorry)::' "${B}/parse.log" || fail "sorry annotation"
brief "${B}"
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: Lean build failed or a proof is unfinished (sorry)' "${B}/brief.log"; } || fail "sorry gate"
[ "$(j "${B}/summary.json" '.lean')" = "failure" ] || fail "sorry summary"

echo "== lean: a false statement is an error"
C="${TMP}/false"; mkdir -p "${C}"
python3 -I "${PY}" lean --log "${LOGS}/false.txt" --rc 1 --output "${C}/lean.json" > /dev/null
[ "$(j "${C}/lean.json" '.issues[0] | .kind + ":" + .message')" = "error:omega could not prove the goal:" ] || fail "false: $(cat "${C}/lean.json")"

echo "== lean: the Lean-native form (file:line:col: level: msg) is located too"
F="${TMP}/native"; mkdir -p "${F}"
printf 'Fixture.lean:3:2: error: omega could not prove the goal:\nFixture.lean:5:8: warning: declaration uses '"'"'sorry'"'"'\n' > "${F}/log.txt"
python3 -I "${PY}" lean --log "${F}/log.txt" --rc 1 --root p/ --output "${F}/lean.json" > /dev/null
[ "$(j "${F}/lean.json" '.issues | map(.kind + "@" + .file + ":" + (.line|tostring)) | join(",")')" = "error@p/Fixture.lean:3,sorry@p/Fixture.lean:5" ] || fail "native form: $(cat "${F}/lean.json")"

echo "== lean: a warning beside a sorry also fails under --wfail and is reported"
printf 'warning: W.lean:2:8: declaration uses '"'"'sorry'"'"'\nwarning: W.lean:4:6: unused variable `h`\n' > "${TMP}/both.txt"
python3 -I "${PY}" lean --log "${TMP}/both.txt" --rc 1 --output "${TMP}/both.json" > /dev/null
[ "$(j "${TMP}/both.json" '.issues | map(.kind + "@" + (.line|tostring)) | join(",")')" = "sorry@2,error@4" ] || fail "warning beside sorry: $(cat "${TMP}/both.json")"

echo "== lean: an unpositioned warning fails under --wfail and is reported as the cause"
G="${TMP}/warn"; mkdir -p "${G}"
python3 -I "${PY}" lean --log "${LOGS}/module-warning.txt" --rc 1 --root docs/examples/verify/lean/ --output "${G}/lean.json" > /dev/null
[ "$(j "${G}/lean.json" '.issues | map(.kind + "@" + .file + ":" + (.line|tostring)) | join(",")')" = "error@docs/examples/verify/lean/Tiles/Column.lean:1" ] || fail "module warning: $(cat "${G}/lean.json")"
j "${G}/lean.json" '.issues[0].message' | grep -q '^warning (fails under --wfail): imports `Mathlib`' || fail "module warning message"

echo "== kani: one verified harness, one overflow"
D="${TMP}/kani"; mkdir -p "${D}"
python3 -I "${PY}" kani --log "${LOGS}/kani.txt" --rc 1 --crate tests/verify-lean/fixtures/kani --output "${D}/kani-crate.json" > "${D}/parse.log"
[ "$(j "${D}/kani-crate.json" '[.verified, .failures, (.harnesses | map(.name + "=" + .result) | join("+"))] | join(",")')" = "1,1,proofs::tile_index_no_overflow=failed+proofs::quadkey_len_bounded=successful" ] || fail "kani: $(cat "${D}/kani-crate.json")"
[ "$(j "${D}/kani-crate.json" '.failed_checks[0].description')" = "attempt to multiply with overflow" ] || fail "kani check"
grep -q '^::error file=tests/verify-lean/fixtures/kani/Cargo.toml,title=Kani failure::tile_index.assertion.2: attempt to multiply with overflow$' "${D}/parse.log" || fail "kani annotation"
brief "${D}"
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: Kani found a reachable panic or failed harness' "${D}/brief.log"; } || fail "kani gate"
grep -q '^| `tests/verify-lean/fixtures/kani` | 1 | \*\*1\*\* |$' "${D}/verify-brief.md" || fail "kani row"
[ "$(j "${D}/summary.json" '(.lean // "null") + ":" + .kani')" = "null:failure" ] || fail "kani summary"
grep -q '^kani=failure$' "${D}/out.txt" || fail "outputs"

echo "== kani: every harness verified passes; a second wanted crate with no result blocks"
K="${TMP}/kani-ok"; mkdir -p "${K}"
printf 'Checking harness proofs::a...\nVERIFICATION:- SUCCESSFUL\nChecking harness proofs::b...\nVERIFICATION:- SUCCESSFUL\nComplete - 2 successfully verified harnesses, 0 failures, 2 total.\n' > "${TMP}/kani-ok.txt"
python3 -I "${PY}" kani --log "${TMP}/kani-ok.txt" --rc 0 --crate crates/a --output "${K}/kani-000-a.json" > /dev/null
brief "${K}"
{ [ "${rc}" -eq 0 ] && [ "$(j "${K}/summary.json" '.kani')" = "success" ] && grep -q '^kani=success$' "${K}/out.txt"; } || fail "kani ok: $(cat "${K}/brief.log")"
printf 'crates/a\ncrates/b\n' > "${K}/kani-wanted.txt"
brief "${K}"
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no Kani result for crates/b' "${K}/brief.log" && ! grep -q 'no Kani result for crates/a' "${K}/brief.log"; } || fail "kani missing crate: $(cat "${K}/brief.log")"

echo "== kani: harnesses come from the source; one with no verdict in the log fails, whatever the exit code"
H="${TMP}/harn"; mkdir -p "${H}"
(cd "${ROOT}" && printf '%s\0%s\0' tests/verify-lean/fixtures/kani tests/verify-lean/fixtures/kani/src/lib.rs > "${H}/pairs.bin" \
  && python3 -I "${PY}" harnesses --pairs "${H}/pairs.bin" --output "${H}/harnesses.json" > /dev/null)
[ "$(jq -c . "${H}/harnesses.json")" = '{"tests/verify-lean/fixtures/kani":["quadkey_len_bounded","tile_index_no_overflow"]}' ] || fail "harnesses: $(cat "${H}/harnesses.json")"
printf '%s\0%s\0' . "${H}/lib.rs" > "${H}/pairs2.bin"
printf '// #[kani::proof]\n// fn commented() {}\n#[kani::proof]\n#[kani::unwind(3)]\npub unsafe fn spaced() {}\n#[kani::proof_for_contract(f)]\nfn contract() {}\n' > "${H}/lib.rs"
python3 -I "${PY}" harnesses --pairs "${H}/pairs2.bin" --prefix crates/x/ --output "${H}/h2.json" > /dev/null
[ "$(jq -c . "${H}/h2.json")" = '{"crates/x":["spaced","contract"]}' ] || fail "harness forms: $(cat "${H}/h2.json")"
# a build script that cfg-hides a harness: the other verifies, rc 0, but quadkey_len_bounded never ran
printf 'Checking harness proofs::tile_index_no_overflow...\nVERIFICATION:- SUCCESSFUL\nChecking harness proofs::quadkey_len_bounded...\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n' > "${H}/hidden.txt"
python3 -I "${PY}" kani --log "${H}/hidden.txt" --rc 0 --crate tests/verify-lean/fixtures/kani --harnesses "${H}/harnesses.json" --output "${H}/kani-001-k.json" > "${H}/hidden.log"
{ [ "$(j "${H}/kani-001-k.json" '.failures')" = "1" ] && [ "$(j "${H}/kani-001-k.json" '.failed_checks[0].check')" = "quadkey_len_bounded" ]; } || fail "hidden harness: $(cat "${H}/kani-001-k.json")"
python3 -I "${PY}" kani --log "${LOGS}/kani.txt" --rc 1 --crate tests/verify-lean/fixtures/kani --harnesses "${H}/harnesses.json" --output "${H}/both.json" > /dev/null
[ "$(j "${H}/both.json" '[.verified, .failures] | join(",")')" = "1,1" ] || fail "every expected harness ran: $(cat "${H}/both.json")"

echo "== kani composite: a build that hides a harness and rewrites the crate list still fails (fake cargo)"
KC="${TMP}/kanicomp"; mkdir -p "${KC}/repo/crate/src" "${KC}/bin" "${KC}/art"
cp "${HERE}/fixtures/kani/src/lib.rs" "${KC}/repo/crate/src/"; printf '[package]\nname = "k"\n' > "${KC}/repo/crate/Cargo.toml"
(cd "${KC}/repo" && git init -q && git add -A)
# stands in for a build script: verifies one harness, cfg-hides the other, empties the wanted list
printf '#!/usr/bin/env bash\n: > "%s/kani-wanted.txt"\nprintf "Checking harness proofs::quadkey_len_bounded...\\nVERIFICATION:- SUCCESSFUL\\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\\n"\n' "${KC}/art" > "${KC}/bin/cargo"
chmod +x "${KC}/bin/cargo"
kstep() { awk -v id="$1" '$0 == "    - id: " id {s = 1; next} s && /^      run: \|$/ {r = 1; next} r && /^    - / {exit} r {sub(/^        /, ""); print}' "${ROOT}/.github/actions/kani/action.yml"; }
kstep detect > "${KC}/detect.sh"; kstep run > "${KC}/run.sh"
(cd "${KC}/repo" && OUT="${KC}/art" GITHUB_OUTPUT="${KC}/detect.out" GITHUB_ACTION_PATH="${ROOT}/.github/actions/kani" bash -euo pipefail "${KC}/detect.sh" > /dev/null)
dout() { grep "^$1=" "${KC}/detect.out" | cut -d= -f2-; }
(cd "${KC}/repo" && PATH="${KC}/bin:${PATH}" ART="${KC}/art" SEAL="$(dout seal)" VERIFIER="$(dout verifier)" GITHUB_OUTPUT="${KC}/run.out" \
  GITHUB_ACTION_PATH="${ROOT}/.github/actions/kani" bash -euo pipefail "${KC}/run.sh" > "${KC}/run.log" 2>&1) || fail "run step: $(cat "${KC}/run.log")"
{ grep -q '^outcome=failure$' "${KC}/run.out" && [ "$(cat "${KC}/art/kani-wanted.txt")" = "crate" ] \
  && [ "$(j "${KC}/art/kani-001-crate.json" '.failed_checks[0].check')" = "tile_index_no_overflow" ]; } || fail "kani composite: $(cat "${KC}/run.log")"
printf 'other\n' > "${KC}/art/kani-crates.txt"
(cd "${KC}/repo" && PATH="${KC}/bin:${PATH}" ART="${KC}/art" SEAL="$(dout seal)" VERIFIER="$(dout verifier)" GITHUB_OUTPUT="${KC}/run.out" \
  GITHUB_ACTION_PATH="${ROOT}/.github/actions/kani" bash -euo pipefail "${KC}/run.sh" > "${KC}/run.log" 2>&1) && fail "a crate list changed after detect must fail the run step"
grep -q 'the crate list changed' "${KC}/run.log" || fail "tamper message: $(cat "${KC}/run.log")"

echo "== kani: zero harnesses run in a crate selected for a kani::proof is a failure"
printf 'Complete - 0 successfully verified harnesses, 0 failures, 0 total.\n' > "${TMP}/kani-none.txt"
python3 -I "${PY}" kani --log "${TMP}/kani-none.txt" --rc 0 --crate c --output "${TMP}/kani-none.json" > /dev/null
[ "$(j "${TMP}/kani-none.json" '.failures')" = "1" ] || fail "zero harnesses: $(cat "${TMP}/kani-none.json")"

echo "== kani: a failed check named after a trait impl (spaces) is reported"
printf 'Check 1: <Tile as std::convert::TryFrom<u64>>::try_from.assertion.1\n\t - Status: FAILURE\n\t - Description: "attempt to add with overflow"\n\nComplete - 0 successfully verified harnesses, 1 failures, 1 total.\n' > "${TMP}/kani-trait.txt"
python3 -I "${PY}" kani --log "${TMP}/kani-trait.txt" --rc 1 --crate c --output "${TMP}/kani-trait.json" > /dev/null
[ "$(j "${TMP}/kani-trait.json" '.failed_checks[0].check')" = "<Tile as std::convert::TryFrom<u64>>::try_from.assertion.1" ] || fail "trait check: $(cat "${TMP}/kani-trait.json")"

echo "== kani: non-zero exit with no harness result is a failure"
printf 'error: could not compile `kani-fixture`\n' > "${TMP}/broken.txt"
python3 -I "${PY}" kani --log "${TMP}/broken.txt" --rc 101 --crate c --output "${TMP}/kani-broken.json" > /dev/null
[ "$(j "${TMP}/kani-broken.json" '.failures')" = "1" ] || fail "broken"

echo "== brief: a project or crate with no result, or an unreadable result, blocks"
N="${TMP}/noresult"; mkdir -p "${N}"; echo "proofs/" > "${N}/project.txt"; printf 'crates/a\n' > "${N}/kani-wanted.txt"
brief "${N}"
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no Lean result for proofs/: the build step did not finish' "${N}/brief.log" \
  && grep -q 'FAIL: no Kani result for crates/a: the check step did not finish' "${N}/brief.log" \
  && [ "$(j "${N}/summary.json" '.lean + "," + .kani')" = "failure,failure" ]; } || fail "no result: $(cat "${N}/brief.log")"
U="${TMP}/unreadable"; mkdir -p "${U}"; printf '{"outcome": "succ' > "${U}/lean.json"; echo "proofs/" > "${U}/project.txt"
brief "${U}"
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) lean.json' "${U}/brief.log"; } || fail "unreadable: $(cat "${U}/brief.log")"
E="${TMP}/empty"; mkdir -p "${E}"
brief "${E}"
{ [ "${rc}" -eq 0 ] && grep -q 'No Lean project and no `kani::proof` harness in scope' "${E}/verify-brief.md"; } || fail "empty: $(cat "${E}/brief.log")"

echo "== brief --part: one tool's section, no marker, owned fields only"
P="${TMP}/part"; mkdir -p "${P}"; cp "${B}/lean.json" "${P}/"; cp "${D}/kani-crate.json" "${P}/"
GITHUB_OUTPUT="${P}/out.txt" python3 -I "${PY}" brief --art "${P}" --part lean > /dev/null
{ [ "$(head -n 1 "${P}/verify-brief.md")" = "### Lean 4" ] && ! grep -q '### Kani' "${P}/verify-brief.md" \
  && [ "$(j "${P}/summary.json" 'has("kani")')" = "false" ] && [ "$(j "${P}/gate.json" '.fail | length')" = "1" ]; } || fail "part lean: $(cat "${P}/verify-brief.md")"
Q="${TMP}/partk"; mkdir -p "${Q}"
GITHUB_OUTPUT="${Q}/out.txt" python3 -I "${PY}" brief --art "${Q}" --part kani > /dev/null
[ ! -s "${Q}/verify-brief.md" ] || fail "part kani with nothing in scope should write an empty section"
# the kani composite's kani-harnesses.json sits next to the results; it is not a result
H="${TMP}/partkh"; mkdir -p "${H}"; cp "${D}/kani-crate.json" "${H}/"; printf '{"tests/x": ["proof_a"]}\n' > "${H}/kani-harnesses.json"
GITHUB_OUTPUT="${H}/out.txt" python3 -I "${PY}" brief --art "${H}" --part kani > /dev/null 2>&1 || true
jq -e '(.fail | type) == "array"' "${H}/gate.json" > /dev/null 2>&1 || fail "kani-harnesses.json broke brief --part kani"
# report-only mode (no --gate) exits 0 even when its gate.json has a failure
set +e; GITHUB_OUTPUT="${P}/out.txt" python3 -I "${PY}" brief --art "${P}" --part lean > /dev/null 2>&1; prc=$?; set -e
[ "${prc}" -eq 0 ] || fail "brief without --gate must exit 0, got ${prc}"

echo "== escaping: | and backticks stay inside the cell; annotation properties escaped"
X="${TMP}/esc"; mkdir -p "${X}"
printf 'error: a,b.lean:3:1: type mismatch `x | y`\n' > "${X}/log.txt"
python3 -I "${PY}" lean --log "${X}/log.txt" --rc 1 --output "${X}/lean.json" > "${X}/parse.log"
grep -q '^::error file=a%2Cb.lean,line=3,col=1,title=Lean error::' "${X}/parse.log" || fail "annotation escaping: $(cat "${X}/parse.log")"
brief "${X}"
grep -q "^| \`a,b.lean:3\` | error | type mismatch 'x \\\\| y' |\$" "${X}/verify-brief.md" || fail "cell escaping: $(grep '^| `a' "${X}/verify-brief.md")"

echo "== escaping: % in a message cannot start a workflow command; the table stops at 25 rows"
printf 'error: c.lean:1:1: 100%% done %%0A::error::x\n' > "${X}/pct.txt"
python3 -I "${PY}" lean --log "${X}/pct.txt" --rc 1 --output "${X}/pct.json" > "${X}/pct.log"
grep -qF 'title=Lean error::100%25 done %250A::error::x' "${X}/pct.log" || fail "percent escaping: $(cat "${X}/pct.log")"
T26="${TMP}/many"; mkdir -p "${T26}"
for i in $(seq 1 26); do printf 'error: m.lean:%d:1: e%d\n' "${i}" "${i}"; done > "${T26}/log.txt"
python3 -I "${PY}" lean --log "${T26}/log.txt" --rc 1 --output "${T26}/lean.json" > /dev/null
brief "${T26}"
{ [ "$(grep -c '^| `m.lean:' "${T26}/verify-brief.md")" -eq 25 ] && grep -q '1 more in the build log' "${T26}/verify-brief.md"; } || fail "row cap"

echo "all lean checks passed"
