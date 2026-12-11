#!/usr/bin/env bash
# Checks the Gobra composite's script on recorded Gobra v26.02 logs: a false
# postcondition (verification), generics and an unresolvable import
# (unsupported), an impure call in a postcondition (typecheck), paths
# prefixed into the repository, a non-zero exit with no located error, and
# the brief and gate with and without fail-on-unsupported. The CI job runs
# the image live on the example and on fixtures/mod. Needs python3 and jq.
# shellcheck disable=SC2016  # markdown backticks inside grep patterns
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
PY="${ROOT}/.github/actions/gobra/gobra.py"
LOGS="${HERE}/fixtures/logs"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
j() { jq -r "$2" "$1"; }
parse() {  # <log> <package> <rc> <art>
  python3 -I "${PY}" parse --log "${LOGS}/$1.txt" --package "$2" --rc "$3" --root "tests/verify-gobra/fixtures/mod/" --output "$4/gobra-$2.json" > "$4/$2.parse"
}

A="${TMP}/all"; mkdir -p "${A}"
echo "== the image digest is the same in the composite, the workflow and the registry"
# Only the gobra row of the registry: other images (ZAP) have their own digests.
n="$(grep -ohE 'viperproject/gobra@sha256:[0-9a-f]{64}|digest `sha256:[0-9a-f]{64}' "${ROOT}/.github/actions/gobra/action.yml" "${ROOT}/.github/workflows/verify-gobra.yml" <(grep 'viperproject/gobra' "${ROOT}/docs/approved-actions.md") | grep -oE '[0-9a-f]{64}' | sort | uniq -c)"
[ "$(printf '%s\n' "${n}" | wc -l)" -eq 1 ] && [ "$(printf '%s' "${n}" | awk '{print $1}')" -eq 3 ] || fail "gobra-image digests differ: ${n}"

echo "== parse: one category per recorded log"
parse bad bad 1 "${A}"
[ "$(j "${A}/gobra-bad.json" '.errors | map(.category + "@" + .file + ":" + (.line|tostring)) | join(",")')" = "verification@tests/verify-gobra/fixtures/mod/bad/bad.go:4" ] || fail "bad: $(cat "${A}/gobra-bad.json")"
[ "$(j "${A}/gobra-bad.json" '.errors[0].message')" = "Postcondition might not hold." ] || fail "bad message"
grep -q '^::error file=tests/verify-gobra/fixtures/mod/bad/bad.go,line=4,col=9,title=gobra verification::Postcondition might not hold.%0AAssertion res > 0 might not hold.$' "${A}/bad.parse" || fail "bad annotation: $(cat "${A}/bad.parse")"
[ "$(j "${A}/gobra-bad.json" '.errors[0].detail')" = "Assertion res > 0 might not hold." ] || fail "bad detail: the failing clause on the next line is kept"
parse generic generic 1 "${A}"
[ "$(j "${A}/gobra-generic.json" '.errors | map(.category + "@" + .file + ":" + (.line|tostring) + ":" + (.col|tostring)) | join(",")')" = "unsupported@tests/verify-gobra/fixtures/mod/generic/generic.go:4:13" ] || fail "generic: $(cat "${A}/gobra-generic.json")"
parse import imports 1 "${A}"
[ "$(j "${A}/gobra-imports.json" '.errors | map(.category) | join(",")')" = "unsupported" ] || fail "import: $(cat "${A}/gobra-imports.json")"
j "${A}/gobra-imports.json" '.errors[0].message' | grep -q "^Explicit qualifier could not be derived" || fail "import message keeps the reason, drops the file prefix"
parse purity purity 1 "${A}"
[ "$(j "${A}/gobra-purity.json" '.errors | map(.category + "@" + .file + ":" + (.line|tostring) + ":" + (.col|tostring)) | join(",")')" = "typecheck@tests/verify-gobra/fixtures/mod/purity/purity.go:6:9,typecheck@tests/verify-gobra/fixtures/mod/purity/purity.go:6:16" ] || fail "purity: $(cat "${A}/gobra-purity.json")"
[ "$(j "${A}/gobra-purity.json" '.errors[0].detail')" = "ensures res == Twice(x)" ] || fail "purity detail keeps the source line, drops the caret: $(j "${A}/gobra-purity.json" '.errors[0].detail')"
D="${TMP}/annot"; mkdir -p "${D}"
parse annot annot 1 "${D}"
[ "$(j "${D}/gobra-annot.json" '.errors | map(.category + "@" + (.line|tostring)) | join(",")')" = "typecheck@6" ] || fail "a parse error in a //@ contract is typecheck, not unsupported: $(cat "${D}/gobra-annot.json")"
printf 'Error at: <x/x.go:3:1> no viable alternative at input \x27<EOF>\x27\nError at: <x/x.go:3:1> Precondition of call checkUnsupported(x) might not hold.\n' > "${D}/eof.txt"
python3 -I "${PY}" parse --log "${D}/eof.txt" --package x --rc 1 --output "${D}/gobra-x.json" > /dev/null
[ "$(j "${D}/gobra-x.json" '.errors | map(.category) | join(",")')" = "typecheck,verification" ] || fail "EOF in a contract is typecheck; 'Unsupported' in a quoted call is not: $(cat "${D}/gobra-x.json")"

echo "== parse: non-zero exit with no located error is still an error"
B="${TMP}/oom"; mkdir -p "${B}"
printf 'java.lang.OutOfMemoryError: Java heap space\n' > "${B}/oom.txt"
python3 -I "${PY}" parse --log "${B}/oom.txt" --package big --rc 1 --output "${B}/gobra-big.json" > /dev/null
[ "$(j "${B}/gobra-big.json" '.errors[0].category + ":" + .errors[0].message')" = "typecheck:Gobra exited 1 without a located error (see the log)" ] || fail "oom: $(cat "${B}/gobra-big.json")"

echo "== brief and gate: verification and typecheck block; unsupported blocks only with --fail-on-unsupported"
run() {  # <art> [args]; sets rc
  set +e
  GITHUB_OUTPUT="$1/out.txt" python3 -I "${PY}" brief --art "$1" "${@:2}" > "$1/brief.log" 2>&1
  rc=$?
  set -e
}
run "${A}" --gate --fail-on-unsupported
[ "${rc}" -eq 1 ] || fail "gate rc ${rc}"
grep -q 'FAIL: 1 Gobra verification error(s): an annotated contract does not hold' "${A}/brief.log" || fail "verification gate: $(cat "${A}/brief.log")"
grep -q 'FAIL: 2 Gobra type-check error(s) in annotated packages' "${A}/brief.log" || fail "typecheck gate"
grep -q 'FAIL: 2 unsupported construct(s): those packages were not verified' "${A}/brief.log" || fail "unsupported gate"
[ "$(j "${A}/summary.json" '[.tool, .gobra, .gobra_unsupported] | join(",")')" = "gobra,1,2" ] || fail "summary.json: $(cat "${A}/summary.json")"
[ "$(j "${A}/summary.json" '[has("counterexamples"), has("unverified"), has("bare_high_risk"), has("gate"), has("packages")] | any')" = "false" ] || fail "summary.json carries fields it does not own"
[ "$(head -n 1 "${A}/verify-brief.md")" = "<!-- verify-gobra -->" ] || fail "brief marker"
[ "$(j "${A}/gate.json" '.fail | length')" = "3" ] || fail "gate.json: $(cat "${A}/gate.json")"
grep -q '^packages=4$' "${A}/out.txt" || fail "packages output"
grep -q '^| `generic` | \*\*1 unsupported\*\* |$' "${A}/verify-brief.md" || fail "package row: $(grep generic "${A}/verify-brief.md")"
grep -q '^verification-errors=1$' "${A}/out.txt" || fail "outputs"
C="${TMP}/unsup"; mkdir -p "${C}"; cp "${A}/gobra-generic.json" "${C}/"
run "${C}" --gate
{ [ "${rc}" -eq 0 ] && grep -q 'warn: 1 unsupported construct(s)' "${C}/brief.log" && grep -q '^gobra=0$' "${C}/out.txt"; } || fail "unsupported advisory (gobra output follows the gate): $(cat "${C}/brief.log")"
cp "${D}/gobra-annot.json" "${C}/"
run "${C}" --gate
[ "${rc}" -eq 1 ] || fail "an annotation typo blocks even without --fail-on-unsupported"

echo "== parse and brief: a verified package (recorded live run of the example) passes"
O="${TMP}/ok"; mkdir -p "${O}"; printf 'orient\n' > "${O}/packages.txt"
python3 -I "${PY}" parse --log "${LOGS}/ok.txt" --package orient --rc 0 --output "${O}/gobra-001-orient.json" > /dev/null
[ "$(j "${O}/gobra-001-orient.json" '.errors | length')" = "0" ] || fail "ok: $(cat "${O}/gobra-001-orient.json")"
run "${O}" --gate --fail-on-unsupported
{ [ "${rc}" -eq 0 ] && grep -q '^| `orient` | verified |$' "${O}/verify-brief.md" && grep -q '^gobra=0$' "${O}/out.txt" && grep -q '^blocking=0$' "${O}/out.txt"; } || fail "verified package: $(cat "${O}/brief.log")"

echo "== scope step: mapped paths with spaces and quotes keep their package; a key with a newline fails"
SC="${TMP}/scope"; mkdir -p "${SC}/mod/geo dir" "${SC}/mod/q\"x"
printf 'module example.com/m\n' > "${SC}/mod/go.mod"
(cd "${SC}/mod" && git init -q)
awk '/^    - id: scope$/ {s = 1} s && /^      run: \|$/ {r = 1; next} r && /^    - / {exit} r {sub(/^        /, ""); print}' "${ROOT}/.github/actions/gobra/action.yml" > "${SC}/scope.sh"
jq -n '{files: {"geo dir/a.go": {rungs: ["gobra"]}, "q\"x/b.go": {rungs: ["gobra"]}, "other/c.go": {rungs: ["fuzz"]}}}' > "${SC}/map.json"
(cd "${SC}/mod" && PACKAGES="" MAP="${SC}/map.json" OUT="${SC}/art" GITHUB_OUTPUT="${SC}/out" bash -euo pipefail "${SC}/scope.sh") > "${SC}/scope.log" 2>&1 || fail "scope: $(cat "${SC}/scope.log")"
[ "$(paste -sd '|' "${SC}/art/packages.txt")" = 'geo dir|q"x' ] || fail "packages: $(cat "${SC}/art/packages.txt")"
jq -n '{files: {"geo/a.go\nx.go": {rungs: ["gobra"]}}}' > "${SC}/nl.json"
! (cd "${SC}/mod" && PACKAGES="" MAP="${SC}/nl.json" OUT="${SC}/art2" GITHUB_OUTPUT="${SC}/out" bash -euo pipefail "${SC}/scope.sh") > "${SC}/nl.log" 2>&1 \
  || fail "a map key with a newline must fail the scope step"
grep -q 'control character' "${SC}/art2/scope-error.txt" || fail "scope error: $(cat "${SC}/nl.log")"

echo "== brief: no package in scope"
D="${TMP}/none"; mkdir -p "${D}"
run "${D}" --gate
{ [ "${rc}" -eq 0 ] && [ "$(j "${D}/summary.json" '.gobra')" = "null" ]; } || fail "empty scope"
grep -q 'No changed package carries the `gobra` rung.' "${D}/verify-brief.md" || fail "empty brief"

echo "== brief: a package in scope with no result blocks (the verify step stopped)"
E="${TMP}/stopped"; mkdir -p "${E}"; cp "${A}/gobra-bad.json" "${E}/"; printf 'bad\nlate\n' > "${E}/packages.txt"
run "${E}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: no Gobra result for late' "${E}/brief.log"; } || fail "missing result must block: $(cat "${E}/brief.log")"
grep -q '^| `late` | \*\*no result\*\* |$' "${E}/verify-brief.md" || fail "no-result row"

echo "== brief: a mapped directory that no longer exists warns; a scope error blocks"
F="${TMP}/skip"; mkdir -p "${F}"; printf 'gone\n' > "${F}/packages.txt"; printf 'gone\n' > "${F}/skipped.txt"
run "${F}" --gate
{ [ "${rc}" -eq 0 ] && grep -q 'warn: mapped path(s) gone no longer exist' "${F}/brief.log"; } || fail "skipped: $(cat "${F}/brief.log")"
echo "package directory 'typo' does not exist" > "${F}/scope-error.txt"
run "${F}" --gate
{ [ "${rc}" -eq 1 ] && grep -q "FAIL: scope: package directory 'typo' does not exist" "${F}/brief.log"; } || fail "scope error must block"

echo "== brief: a truncated result blocks"
G="${TMP}/trunc"; mkdir -p "${G}"; printf '{"package": "x", ' > "${G}/gobra-001-x.json"
run "${G}" --gate
{ [ "${rc}" -eq 1 ] && grep -q 'FAIL: unreadable artefact(s) gobra-001-x.json' "${G}/brief.log"; } || fail "truncated: $(cat "${G}/brief.log")"

echo "== annotations and table: ',' ':' '|' and newlines cannot break out"
H="${TMP}/odd"; mkdir -p "${H}"
printf '10:00:00.000 [t] ERROR x - Error at: <a,b:1:2> bad | pipe %%s\n' > "${H}/odd.txt"
python3 -I "${PY}" parse --log "${H}/odd.txt" --package odd --rc 1 --output "${H}/gobra-odd.json" > "${H}/odd.parse"
grep -q '^::error file=a%2Cb,line=1,col=2,title=gobra verification::bad | pipe %25s$' "${H}/odd.parse" || fail "escaping: $(cat "${H}/odd.parse")"
run "${H}" --gate
grep -q 'bad \\| pipe' "${H}/verify-brief.md" || fail "table cell escaping: $(grep pipe "${H}/verify-brief.md")"

echo "all gobra checks passed"
