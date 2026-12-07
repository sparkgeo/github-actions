#!/usr/bin/env bash
# Runs the pytest composite's report script against recorded JUnit and
# coverage XML and asserts the exit code, outputs and annotations. Executed
# in CI by the Pytest job and locally with: bash tests/test-python/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REPORT="$ROOT/.github/actions/pytest/report.py"
[ -f "$REPORT" ] || { echo "FAIL: $REPORT missing"; exit 1; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
X="$HERE/fixtures/xml"

fails=0
run() {  # <junit> <coverage or -> <threshold> <pytest rc> [workdir]: outputs to $TMP/out, log to $TMP/log
  : > "$TMP/out"
  local cov="$X/$2"; [ "$2" = "-" ] && cov="$X/does-not-exist.xml"
  GITHUB_OUTPUT="$TMP/out" GITHUB_STEP_SUMMARY="$TMP/summary" JUNIT_XML="$X/$1" COVERAGE_XML="$cov" \
    COVERAGE_THRESHOLD="$3" PYTEST_RC="$4" WORKDIR="${5:-.}" python3 -I "$REPORT" > "$TMP/log" 2>&1
}
get() { grep "^$1=" "$TMP/out" | cut -d= -f2-; }
check() {  # <description> <command...>
  if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "$TMP/log"; fails=$((fails+1)); fi
}

# junit | coverage | threshold | pytest rc | rc | total | failed | skipped | coverage | ::error lines
while IFS='|' read -r junit cov thr prc want_rc want_total want_failed want_skipped want_cov want_err; do
  run "$junit" "$cov" "$thr" "$prc"; rc=$?
  got="rc=$rc total=$(get tests-total) failed=$(get tests-failed) skipped=$(get tests-skipped) cov=$(get coverage-percent) errors=$(grep -c '^::error' "$TMP/log")"
  want="rc=$want_rc total=$want_total failed=$want_failed skipped=$want_skipped cov=$want_cov errors=$want_err"
  check "$junit $cov thr=$thr pytest=$prc -> $want" test "$got" = "$want"
done <<'CASES'
junit-pass.xml|coverage-100.xml|80|0|0|3|0|0|100.0|0
junit-pass.xml|coverage-100.xml|100|0|0|3|0|0|100.0|0
junit-pass.xml|coverage-partial.xml|80|0|0|3|0|0|83.3|0
junit-pass.xml|coverage-partial.xml|83.3|0|0|3|0|0|83.3|0
junit-pass.xml|coverage-partial.xml|83.4|0|1|3|0|0|83.3|1
junit-pass.xml|coverage-partial.xml|90|0|1|3|0|0|83.3|1
junit-fail.xml|coverage-partial.xml|80|1|1|3|2|0|83.3|3
junit-fail.xml|coverage-partial.xml|90|1|1|3|2|0|83.3|4
junit-pass.xml|coverage-100.xml|0|0|0|3|0|0|100.0|0
junit-pass.xml|-|80|0|1|3|0|0||2
junit-pass.xml|-|0|0|0|3|0|0||1
junit-error-skip.xml|coverage-100.xml|0|1|1|3|1|1|100.0|2
junit-empty.xml|coverage-100.xml|0|5|1|0|0|0|100.0|1
junit-pass.xml|coverage-100.xml|0|2|1|3|0|0|100.0|1
does-not-exist.xml|coverage-100.xml|0|3|1|||||1
CASES

run junit-fail.xml coverage-100.xml 0 1
check "annotation names file, line (xunit1 + 1) and an escaped title" \
  grep -qxF '::error file=tests/test_calc.py,line=6,title=pytest tests.test_calc%3A%3Atest_add::assert 5 == 6 + where 5 = add(2, 3)' "$TMP/log"
run junit-fail.xml coverage-100.xml 0 1 services/api
check "file is relative to the repository root when working-directory is set" \
  grep -q '^::error file=services/api/tests/test_calc.py,line=6,' "$TMP/log"
run junit-inject.xml coverage-100.xml 0 1
check "test names and messages cannot start a workflow command" \
  bash -c "! grep -qE '^::(warning|error)::forged' '$TMP/log' && grep -qxF '::error file=tests/t%3A1.py,line=1,title=pytest tests.a%2Cb%3A%3Atest_x[%250A%3A%3Aerror%3A%3Aforged]::100%25 wrong ::warning::forged' '$TMP/log'"
run junit-empty.xml coverage-100.xml 0 5
check "no tests collected says so" grep -q 'pytest collected no tests (exit code 5)' "$TMP/log"
echo "$fails failure(s)"
exit "$fails"
