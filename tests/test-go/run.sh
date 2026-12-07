#!/usr/bin/env bash
# Converts recorded `go test -json` output to JUnit with the go-test
# composite's converter, then runs the shared report script
# (.github/actions/pytest/report.py) in go mode and asserts the exit code,
# outputs and annotations. Executed in CI by the test-go job and locally
# with: bash tests/test-go/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CONVERT="$ROOT/.github/actions/go-test/gotest2junit.py"
REPORT="$ROOT/.github/actions/pytest/report.py"
[ -f "$CONVERT" ] || { echo "FAIL: $CONVERT missing"; exit 1; }
[ -f "$REPORT" ] || { echo "FAIL: $REPORT missing"; exit 1; }

fails=0
# gotest json | coverage % | threshold | expected rc | expected failed | expected skipped | expected coverage | expected annotation (grep -c pattern)
while IFS='|' read -r json cov threshold want_rc want_failed want_skipped want_cov want_annot; do
  out="$(mktemp)"; log="$(mktemp)"; summary="$(mktemp)"; junit="$(mktemp)"
  export GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" REPORT_TOOL=go
  MODULE_PATH=example.com/calc python3 -I "$CONVERT" "$HERE/fixtures/json/$json" "$junit" || { echo "FAIL $json: converter exited $?"; fails=$((fails+1)); continue; }
  # WORKDIR=svc: the module sits in svc/, so annotations need that prefix.
  export JUNIT_XML="$junit" COVERAGE_XML='' COVERAGE_PERCENT="$cov" COVERAGE_THRESHOLD="$threshold" WORKDIR=svc
  python3 -I "$REPORT" > "$log" 2>&1; rc=$?
  got_failed="$(grep '^tests-failed=' "$out" | cut -d= -f2-)"
  got_skipped="$(grep '^tests-skipped=' "$out" | cut -d= -f2-)"
  got_cov="$(grep '^coverage-percent=' "$out" | cut -d= -f2-)"
  got_annot=$(grep -cE "^::error file=svc/calc/calc_test\.go,line=7,title=go example\.com/calc/calc%3A%3ATestAdd::Add\(2, 3\) = 5, want 6" "$log")
  # A panic has no file:line in its output: the annotation must be job-level,
  # never the import path masquerading as a file.
  bad_file=$(grep -cE "^::error file=example\.com" "$log")
  if [ "$rc" = "$want_rc" ] && [ "$bad_file" = 0 ] && [ "$got_failed" = "$want_failed" ] && [ "$got_skipped" = "$want_skipped" ] && [ "$got_cov" = "$want_cov" ] && [ "$got_annot" = "$want_annot" ] && grep -q '^## go' "$summary"; then
    echo "ok   $json cov=$cov thr=$threshold -> rc=$rc failed=$got_failed skipped=$got_skipped cov=$got_cov annotation=$got_annot"
  else
    echo "FAIL $json cov=$cov thr=$threshold -> rc=$rc (want $want_rc) failed='$got_failed' (want '$want_failed') skipped='$got_skipped' (want '$want_skipped') cov='$got_cov' (want '$want_cov') annotation=$got_annot (want $want_annot)"; fails=$((fails+1))
  fi
done <<'CASES'
gotest-pass.jsonl|100.0|80|0|0|0|100.0|0
gotest-pass.jsonl|83.3|90|1|0|0|83.3|0
gotest-pass.jsonl|83.3|0|0|0|0|83.3|0
gotest-fail.jsonl|0.0|80|1|2|1|0.0|1
gotest-fail.jsonl|0.0|0|1|2|1|0.0|1
CASES
# extra NAME JSON COVERAGE_PERCENT THRESHOLD TEST_RC WANT_RC PATTERN...
# Converts JSON (module at the repo root), runs the gate, and wants rc WANT_RC plus
# one line matching each extended-regex PATTERN in its output and annotations.
extra() {
  local name="$1" json="$2" cov="$3" thr="$4" trc="$5" want_rc="$6"; shift 6
  local junit out log rc p miss=""
  junit="$(mktemp)"; out="$(mktemp)"; log="$(mktemp)"
  if [ -n "$json" ]; then
    MODULE_PATH=example.com/calc python3 -I "$CONVERT" "$HERE/fixtures/json/$json" "$junit" >/dev/null
  else
    : > "$junit.jsonl"; MODULE_PATH=example.com/calc python3 -I "$CONVERT" "$junit.jsonl" "$junit" >/dev/null
  fi
  GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY=/dev/null REPORT_TOOL=go JUNIT_XML="$junit" COVERAGE_XML="" WORKDIR=. \
    COVERAGE_PERCENT="$cov" COVERAGE_THRESHOLD="$thr" TEST_RC="$trc" python3 -I "$REPORT" > "$log" 2>&1; rc=$?
  for p in "$@"; do grep -qhE "$p" "$out" "$log" || miss="$miss [$p]"; done
  if [ "$rc" = "$want_rc" ] && [ -z "$miss" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name -> rc=$rc (want $want_rc), missing:$miss"; sed 's/^/     /' "$out" "$log"; fails=$((fails+1))
  fi
}

extra "pass: totals" gotest-pass.jsonl 100.0 80 0 0 '^tests-total=3$' '^tests-skipped=0$'
extra "fail: totals and panic annotation" gotest-fail.jsonl 0.0 0 1 1 '^tests-total=4$' \
  '^::error title=go example\.com/calc/calc%3A%3ATestPanics::panic: assignment to entry in nil map'
# A failing subtest fails its parent too: count it once, annotate it once.
extra "failing subtest counted once" gotest-subtest.jsonl 100.0 0 1 1 '^tests-total=2$' '^tests-failed=1$' \
  '^::error file=calc/calc_test\.go,line=13,'
# A compile error leaves only package events: a synthetic case carries the
# compiler message, and the passing package beside it does not hide it.
extra "build error beside a passing package" gotest-build-error.jsonl '' 0 1 1 '^tests-failed=1$' \
  '%3A%3A\(package\)::calc/calc\.go:3:41: undefined: undefinedName'
# go test exited non-zero but the JSON holds no failed test (e.g. killed
# after the last test): the gate must still fail, and say why.
extra "TEST_RC=1 with clean JSON" gotest-pass.jsonl 100.0 0 1 1 '^::error title=go::go exited 1 without a failed test'
# Colour codes in test output are invalid in XML: the converter drops them.
extra "ANSI escapes in output" gotest-ansi.jsonl 100.0 0 1 1 '^::error file=calc/calc_test\.go,line=9,.*::\[31mred\[0m$'
extra "empty stream" "" '' 0 1 1 '^::error title=go::no tests ran'
extra "no coverage profile, threshold 80" gotest-pass.jsonl '' 80 0 1 'no coverage data'
extra "COVERAGE_PERCENT not a number" gotest-pass.jsonl abc 80 0 1 'COVERAGE_PERCENT is not a number'

echo "$fails failure(s)"
exit "$fails"
