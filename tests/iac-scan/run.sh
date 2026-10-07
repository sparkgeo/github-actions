#!/usr/bin/env bash
# Runs the checkov composite's gate script against recorded checkov JSON
# output and asserts the exit code per fail-on-severity. Executed in CI by
# the iac-scan job and locally with: bash tests/iac-scan/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
GATE="$ROOT/.github/actions/checkov/gate.sh"
[ -f "$GATE" ] || { echo "FAIL: $GATE missing"; exit 1; }

fails=0
# fixture | fail-on | expected rc | expected failed-count | expect annotation
while IFS='|' read -r fixture fail_on want_rc want_count want_annot; do
  out="$(mktemp)"; log="$(mktemp)"; export GITHUB_OUTPUT="$out"; : > "$out"
  export RESULTS_JSON="$HERE/fixtures/$fixture" FAIL_ON="$fail_on" DIRECTORY="tests/iac-scan/fixtures/x"
  bash "$GATE" > "$log" 2>&1; rc=$?
  got_count="$(grep '^failed-count=' "$out" | cut -d= -f2-)"
  got_annot=$(grep -cE '^::(warning|error) file=' "$log")
  ok=1
  [ "$rc" = "$want_rc" ] || ok=0
  [ "$got_count" = "$want_count" ] || ok=0
  if [ "$want_annot" = "yes" ]; then [ "$got_annot" -gt 0 ] || ok=0; else [ "$got_annot" -eq 0 ] || ok=0; fi
  if [ "$ok" = 1 ]; then
    echo "ok   $fixture $fail_on -> rc=$rc failed-count=$got_count annotations=$got_annot"
  else
    echo "FAIL $fixture $fail_on -> rc=$rc (want $want_rc) failed-count='$got_count' (want '$want_count') annotations=$got_annot (want $want_annot)"
    fails=$((fails+1))
  fi
done <<'CASES'
results-insecure.json|high|1|19|yes
results-insecure.json|medium|1|19|yes
results-insecure.json|low|1|19|yes
results-insecure.json|critical|0|19|yes
results-insecure.json|none|0|19|yes
results-clean.json|high|0|0|no
results-clean.json|none|0|0|no
results-insecure.json|bogus|1||no
CASES
check() {  # <description> <command...>: counts a failure when the command fails
  local d="$1"; shift
  if "$@"; then echo "ok   $d"; else echo "FAIL $d"; fails=$((fails+1)); fi
}
T="$(mktemp -d)"
run() {  # <results json> <fail-on> -> rc in $rc, log in $T/log
  GITHUB_OUTPUT="$T/out" RESULTS_JSON="$1" FAIL_ON="$2" DIRECTORY="infra" bash "$GATE" > "$T/log" 2>&1; rc=$?
}

# Annotation level: error when the gate blocks, warning when it does not.
run "$HERE/fixtures/results-insecure.json" high
check "blocking findings annotate as errors" grep -q '^::error file=infra/' "$T/log"
run "$HERE/fixtures/results-insecure.json" none
check "non-blocking findings annotate as warnings" grep -q '^::warning file=infra/' "$T/log"

# PR-controlled text cannot start a workflow command or add properties.
jq '.results.failed_checks[0].resource = "evil\n::add-mask::x" | .results.failed_checks[0].file_path = "/a,title=x:y.tf" | .results.failed_checks[0].file_line_range = ["1\n::x"]' \
  "$HERE/fixtures/results-insecure.json" > "$T/inject.json"
run "$T/inject.json" high
check "injected newline does not start a command" bash -c "! grep -q '^::add-mask::' '$T/log'"
check "resource newline escaped" grep -q 'evil%0A::add-mask::x' "$T/log"
check "file property escapes , and :" grep -q '^::error file=infra/a%2Ctitle=x%3Ay.tf,line=1,' "$T/log"

# Several frameworks: checkov writes an array of reports; counts add up.
jq -s '.' "$HERE/fixtures/results-insecure.json" "$HERE/fixtures/results-clean.json" > "$T/multi.json"
run "$T/multi.json" high
check "array output: failed-count summed" grep -qx 'failed-count=19' "$T/out"
check "array output: blocks" test "$rc" -eq 1

# Unreadable output fails closed, even at none.
printf '\n' > "$T/blank.json"; echo 'not json' > "$T/bad.json"
for f in blank bad missing; do
  run "$T/$f.json" none
  check "$f output fails closed" test "$rc" -ne 0
done
rm -rf "$T"

echo "$fails failure(s)"
exit "$fails"
