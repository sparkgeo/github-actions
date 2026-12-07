#!/usr/bin/env bash
# Runs the shared test report script (.github/actions/pytest/report.py) in
# node mode against recorded vitest JUnit and cobertura XML and asserts the
# exit code, outputs and annotations. Executed in CI by the test-node job
# and locally with: bash tests/test-node/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REPORT="$ROOT/.github/actions/pytest/report.py"
[ -f "$REPORT" ] || { echo "FAIL: $REPORT missing"; exit 1; }

fails=0
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
# junit | coverage | threshold | expected rc | expected failed | expected coverage | expected ::error annotations with file=
while IFS='|' read -r junit cov threshold want_rc want_failed want_cov want_annot; do
  out="$TMPD/out"; log="$TMPD/log"; summary="$TMPD/summary"; : > "$out"; : > "$summary"
  GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" REPORT_TOOL=vitest \
    JUNIT_XML="$HERE/fixtures/xml/$junit" COVERAGE_XML="$HERE/fixtures/xml/$cov" COVERAGE_THRESHOLD="$threshold" \
    python3 -I "$REPORT" > "$log" 2>&1; rc=$?
  got_failed="$(grep '^tests-failed=' "$out" | cut -d= -f2-)"
  got_cov="$(grep '^coverage-percent=' "$out" | cut -d= -f2-)"
  got_annot=$(grep -cE '^::error file=test/calc\.test\.js,line=1,title=vitest ' "$log")
  if [ "$rc" = "$want_rc" ] && [ "$got_failed" = "$want_failed" ] && [ "$got_cov" = "$want_cov" ] && [ "$got_annot" = "$want_annot" ] && grep -q '^## vitest' "$summary"; then
    echo "ok   $junit $cov thr=$threshold -> rc=$rc failed=$got_failed cov=$got_cov annotations=$got_annot"
  else
    echo "FAIL $junit $cov thr=$threshold -> rc=$rc (want $want_rc) failed='$got_failed' (want '$want_failed') cov='$got_cov' (want '$want_cov') annotations=$got_annot (want $want_annot)"; fails=$((fails+1))
  fi
done <<'CASES'
junit-pass.xml|coverage-100.xml|80|0|0|100.0|0
junit-pass.xml|coverage-partial.xml|80|1|0|25.0|0
junit-pass.xml|coverage-partial.xml|0|0|0|25.0|0
junit-pass.xml|coverage-partial.xml|25|0|0|25.0|0
junit-fail.xml|coverage-100.xml|80|1|2|100.0|2
CASES

# Report behaviour outside the table: working-directory paths, the runner's
# exit code, zero tests, and jest names that hold "/".
X="$HERE/fixtures/xml"
run() {  # <junit> <test rc> [workdir]: annotations to $log, rc to $rc
  log="$TMPD/log"
  GITHUB_OUTPUT=/dev/null GITHUB_STEP_SUMMARY=/dev/null REPORT_TOOL=vitest JUNIT_XML="$X/$1" \
    COVERAGE_XML="$X/coverage-100.xml" COVERAGE_THRESHOLD=0 TEST_RC="$2" WORKDIR="${3:-.}" \
    python3 -I "$REPORT" > "$log" 2>&1; rc=$?
}
check() {  # <description> <command...>
  if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails+1)); fi
}
run junit-fail.xml 1 apps/web
check "annotation path includes working-directory" grep -q '^::error file=apps/web/test/calc.test.js,line=1,title=vitest ' "$log"
run junit-pass.xml 1
check "non-zero exit without a failed test fails" test "$rc" = 1
check "non-zero exit is named" grep -q 'vitest exited 1 without a failed test' "$log"
run junit-empty.xml 0
check "zero tests fails" test "$rc" = 1
check "zero tests is named" grep -q '::no tests ran$' "$log"
run junit-jest-route.xml 1
check "jest name with / is not a file path" grep -q '^::error title=vitest GET /users returns 200' "$log"
echo "$fails failure(s)"
exit "$fails"
