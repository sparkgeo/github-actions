#!/usr/bin/env bash
# Checks the fuzz composite's driver against the fixture targets: the python
# atheris targets (one plants a crash on "{!", one is clean) and the Go fuzz
# functions (same shape), each for a few seconds; the rust path and the
# tracking-issue script run against stub cargo and gh binaries, so no issue is
# ever opened. Needs python3 with atheris (FUZZ_PYTHON, default: a venv created
# here from the hash lock), go and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
DRIVER="${ROOT}/.github/actions/fuzz/fuzz.py"
ISSUE="${ROOT}/.github/actions/fuzz/issue.py"
FIX="${HERE}/fixtures"
DURATION="${FUZZ_DURATION:-20s}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

if [ -z "${FUZZ_PYTHON:-}" ]; then
  python3 -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps \
    -r "${ROOT}/.github/actions/fuzz/requirements.txt"
  FUZZ_PYTHON="${TMP}/env/bin/python"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <workdir> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  (cd "$2" && GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${DRIVER}" --crash-dir "${TMP}/$1.crashes" --output "${TMP}/$1.json" --python "${FUZZ_PYTHON}" "${@:3}") > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
status() { jq -r --arg t "$2" '.results[] | select(.target == $t) | .status' "${TMP}/$1.json"; }
output() { grep "^$2=" "${TMP}/$1.out" | cut -d= -f2-; }

echo "== python: fuzz_parse.py crashes on {!, fuzz_clean.py does not"
run py "${FIX}/python" --runtime python --targets fuzz_parse.py,fuzz_clean.py --duration "${DURATION}" --corpus-dir "${TMP}/corpus"
[ "${rc}" -eq 1 ] || fail "python rc ${rc}: $(tail -20 "${TMP}/py.log")"
[ "$(status py fuzz_parse.py)" = "crash" ] || fail "fuzz_parse.py should crash: $(jq -c .results "${TMP}/py.json")"
[ "$(status py fuzz_clean.py)" = "ok" ] || fail "fuzz_clean.py should be ok"
CRASH="$(jq -r '.results[0].crashes[0].file' "${TMP}/py.json")"
[ "$(head -c 2 "${CRASH}")" = "{!" ] || fail "crash input should start with {!: $(xxd "${CRASH}" | head -1)"
jq -e '.results[0].log_tail | contains("fixture crash")' "${TMP}/py.json" >/dev/null || fail "log_tail should carry the exception"
grep -q "^::error title=fuzz fuzz_parse.py::crash input crash-[0-9a-f]* (sha256 [0-9a-f]\{12\})" "${TMP}/py.log" || fail "crash annotation: $(grep '::error' "${TMP}/py.log")"
grep -q "^## Fuzz (python): 2 target(s) x ${DURATION}, 1 crash input(s), 1 crashing target(s), 0 target(s) that did not run" "${TMP}/py.summary" || fail "summary: $(head -1 "${TMP}/py.summary")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^| `fuzz_clean.py` | ok | none |' "${TMP}/py.summary" || fail "clean row"
grep -q '^### fuzz_parse.py$' "${TMP}/py.summary" || fail "log section for the crashing target"
[ "$(output py crash-count)" = "1" ] || fail "crash-count output"
[ "$(output py crashing-targets)" = "fuzz_parse.py" ] || fail "crashing-targets output"
[ "$(output py error-count)" = "0" ] || fail "error-count output"
[ -n "$(ls "${TMP}/corpus/fuzz_parse")" ] || fail "corpus directory populated for the parse target"

echo "== go: FuzzParse crashes, FuzzClean does not; the crasher is copied out of testdata"
rm -rf "${FIX}/go/parse/testdata"  # a crasher left by an earlier run would fail on replay instead
run go "${FIX}/go" --runtime go --targets ./parse:FuzzParse,./parse:FuzzClean --duration "${DURATION}"
[ "${rc}" -eq 1 ] || fail "go rc ${rc}: $(tail -20 "${TMP}/go.log")"
[ "$(status go ./parse:FuzzParse)" = "crash" ] || fail "FuzzParse should crash: $(jq -c .results "${TMP}/go.json")"
[ "$(status go ./parse:FuzzClean)" = "ok" ] || fail "FuzzClean should be ok"
GO_CRASH="$(jq -r '.results[0].crashes[0].file' "${TMP}/go.json")"
[ -s "${GO_CRASH}" ] || fail "go crash input copied"
case "${GO_CRASH}" in */parse_FuzzParse/*) ;; *) fail "crash dir name: ${GO_CRASH}" ;; esac
grep -q '^go test fuzz v1' "${GO_CRASH}" || fail "go crash input format"
rm -rf "${FIX}/go/parse/testdata"

echo "== go: a committed crasher fails on replay and is reported as a crash"
mkdir -p "${FIX}/go/parse/testdata/fuzz/FuzzParse"
printf 'go test fuzz v1\n[]byte("{!")\n' > "${FIX}/go/parse/testdata/fuzz/FuzzParse/committed"
run replay "${FIX}/go" --runtime go --targets ./parse:FuzzParse --duration 3s
rm -rf "${FIX}/go/parse/testdata"
[ "$(status replay ./parse:FuzzParse)" = "crash" ] || fail "replayed crasher: $(jq -c .results "${TMP}/replay.json")"
[ "$(jq -r '.results[0].crashes[0].file' "${TMP}/replay.json" | xargs basename)" = "committed" ] || fail "replayed crasher file"

echo "== go: a failing f.Add seed has no file and still counts as a crash"
cp -r "${FIX}/go" "${TMP}/goseed"
cat > "${TMP}/goseed/parse/seed_test.go" <<'EOF'
package parse

import "testing"

func FuzzSeed(f *testing.F) {
	f.Add([]byte("{!"))
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b) })
}
EOF
run seed "${TMP}/goseed" --runtime go --targets ./parse:FuzzSeed --duration 3s
[ "$(status seed ./parse:FuzzSeed)" = "crash" ] || fail "f.Add seed: $(jq -c .results "${TMP}/seed.json")"
[ "$(output seed crash-count)" = "1" ] || fail "f.Add seed crash-count"
grep -q 'FuzzSeed f.Add seed' "$(jq -r '.results[0].crashes[0].file' "${TMP}/seed.json")" || fail "f.Add seed record"

echo "== go: a fuzz function that does not exist is an error, not ok"
run nogo "${FIX}/go" --runtime go --targets ./parse:FuzzMissing --duration 3s
[ "${rc}" -eq 1 ] || fail "missing Go fuzz function rc ${rc}"
[ "$(status nogo ./parse:FuzzMissing)" = "error" ] || fail "missing Go fuzz function: $(jq -c .results "${TMP}/nogo.json")"

echo "== a target that cannot run is an error, counted apart from crashes"
run bad "${FIX}/python" --runtime python --targets missing.py --duration 5s --corpus-dir "${TMP}/corpus"
[ "${rc}" -eq 1 ] || fail "missing target rc ${rc}"
[ "$(status bad missing.py)" = "error" ] || fail "missing target status"
grep -q '^::error title=fuzz missing.py::target did not run cleanly' "${TMP}/bad.log" || fail "error annotation"
[ "$(output bad crash-count)" = "0" ] && [ "$(output bad error-count)" = "1" ] && [ "$(output bad error-targets)" = "missing.py" ] \
  || fail "error outputs: $(cat "${TMP}/bad.out")"

echo "== timeout-, oom- and leak- artifacts count as crashes"
mkdir -p "${TMP}/pre.crashes/fuzz_clean.py"
: > "${TMP}/pre.crashes/fuzz_clean.py/timeout-0123"
run pre "${FIX}/python" --runtime python --targets fuzz_clean.py --duration 3s --corpus-dir "${TMP}/corpus"
[ "$(status pre fuzz_clean.py)" = "crash" ] || fail "timeout- artifact: $(jq -c .results "${TMP}/pre.json")"

echo "== two targets the name cleanup maps alike get their own crash directories"
run names "${FIX}/python" --runtime python --targets fuzz_clean.py,./fuzz_clean.py --duration 2s --corpus-dir "${TMP}/corpus"
[ -d "${TMP}/names.crashes/fuzz_clean.py" ] && [ -d "${TMP}/names.crashes/fuzz_clean.py-2" ] || fail "crash dirs: $(ls "${TMP}/names.crashes")"

echo "== rust: cargo-fuzz artifacts are collected (stub cargo)"
mkdir -p "${TMP}/bin" "${TMP}/rust"
cat > "${TMP}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
# stub: cargo +nightly fuzz run <target> -- ...
mkdir -p "fuzz/artifacts/$4" && printf 'boom' > "fuzz/artifacts/$4/crash-feed" && echo "==1== ERROR: libFuzzer: deadly signal" && exit 1
EOF
chmod +x "${TMP}/bin/cargo"
PATH="${TMP}/bin:${PATH}" run rust "${TMP}/rust" --runtime rust --targets parse_tile --duration 2s
[ "$(status rust parse_tile)" = "crash" ] || fail "rust: $(jq -c .results "${TMP}/rust.json")"
[ "$(cat "$(jq -r '.results[0].crashes[0].file' "${TMP}/rust.json")")" = "boom" ] || fail "rust crash input copied"

echo "== duration and time budget"
run dur "${FIX}/python" --runtime python --targets fuzz_clean.py --duration 10x
grep -q 'duration must look like 30s, 10m or 1h' "${TMP}/dur.log" || fail "duration error"
run zero "${FIX}/python" --runtime python --targets fuzz_clean.py --duration 0
grep -q 'be above zero' "${TMP}/zero.log" || fail "zero duration accepted"
run budget "${FIX}/python" --runtime python --targets a.py,b.py --duration 1h --budget-minutes 60
grep -q 'more than timeout-minutes 60' "${TMP}/budget.log" || fail "budget: $(cat "${TMP}/budget.log")"

echo "== tracking issue: create, comment on a new input, skip a known one (stub gh)"
cat > "${TMP}/bin/gh" <<'EOF'
#!/usr/bin/env bash
# stub: records each call; answers issue list/view from GH_LIST and GH_VIEW
printf '%s\n' "$*" >> "${GH_LOG}"
case "$1 $2" in
  "issue list") cat "${GH_LIST}" ;;
  "issue view") cat "${GH_VIEW}" ;;
  "issue create") cat > "${GH_LOG}.body"; echo "https://github.com/o/r/issues/9" ;;
  "issue comment") cat > "${GH_LOG}.body" ;;
esac
EOF
chmod +x "${TMP}/bin/gh"
SHA="$(jq -r '.results[0].crashes[0].sha256' "${TMP}/py.json")"
TITLE="fuzz: crash in fuzz_parse.py (python)"
issue() {  # <case> <list json> <view json> [report]
  export GH_LOG="${TMP}/$1.gh" GH_LIST="${TMP}/$1.list" GH_VIEW="${TMP}/$1.view"
  printf '%s' "$2" > "${GH_LIST}"; printf '%s' "$3" > "${GH_VIEW}"; : > "${GH_LOG}"
  PATH="${TMP}/bin:${PATH}" python3 -I "${ISSUE}" --report "${4:-${TMP}/py.json}" --runtime python \
    --run-url https://example.invalid/run/1 --artifact fuzz-crashes-python > "${TMP}/$1.log" 2>&1 || fail "issue.py $1: $(cat "${TMP}/$1.log")"
}
issue new '[]' '{}'
grep -q "^issue create --title ${TITLE} --label fuzz-crash --body-file -$" "${TMP}/new.gh" || fail "create: $(cat "${TMP}/new.gh")"
grep -q "sha256 \`${SHA}\`" "${TMP}/new.gh.body" || fail "body lists the crash sha256"
issue other "[{\"number\":3,\"title\":\"fuzz: crash in other.py (python)\"}]" '{}'
grep -q '^issue create' "${TMP}/other.gh" || fail "a different title should create"
# shellcheck disable=SC2016  # literal markdown backticks in the canned issue body
issue again "[{\"number\":4,\"title\":\"${TITLE}\"}]" '{"body":"old input sha256 `abc`","comments":[]}'
grep -q '^issue comment 4 --body-file -$' "${TMP}/again.gh" || fail "comment on the open issue: $(cat "${TMP}/again.gh")"
issue known "[{\"number\":4,\"title\":\"${TITLE}\"}]" "{\"body\":\"x\",\"comments\":[{\"body\":\"sha256 \`${SHA}\`\"}]}"
! grep -q '^issue \(create\|comment\)' "${TMP}/known.gh" || fail "a known input should add nothing: $(cat "${TMP}/known.gh")"
jq '.results[0].log_tail = "before\n```\nafter"' "${TMP}/py.json" > "${TMP}/fence.json"
issue fence '[]' '{}' "${TMP}/fence.json"
grep -q '^````$' "${TMP}/fence.gh.body" || fail "a log tail with a fence gets a longer fence"
mkdir -p "${TMP}/bin403"
printf '#!/usr/bin/env bash\necho "HTTP 403: Resource not accessible by integration" >&2\nexit 1\n' > "${TMP}/bin403/gh"
chmod +x "${TMP}/bin403/gh"
if PATH="${TMP}/bin403:${PATH}" python3 -I "${ISSUE}" --report "${TMP}/py.json" --runtime python --run-url u --artifact a > "${TMP}/403.log" 2>&1; then
  fail "a 403 from gh should fail"
fi
grep -q 'needs issues: write' "${TMP}/403.log" || fail "403 hint: $(cat "${TMP}/403.log")"

echo "all fuzz checks passed"
