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
FX="$HERE/fixtures"
check() {  # <description> <command...>: counts a failure when the command fails
  local d="$1"; shift
  if "$@"; then echo "ok   $d"; else echo "FAIL $d"; fails=$((fails+1)); fi
}
T="$(mktemp -d)"
run() {  # <results json> <fail-on> [directory] [frameworks] -> rc in $rc, log in $T/log, outputs in $T/out
  : > "$T/out"
  GITHUB_OUTPUT="$T/out" RESULTS_JSON="$1" FAIL_ON="$2" DIRECTORY="${3:-infra}" FRAMEWORKS="${4:-}" bash "$GATE" > "$T/log" 2>&1; rc=$?
}
out() { grep "^$1=" "$T/out" | cut -d= -f2-; }
annots() { grep -cE '^::(warning|error) file=' "$T/log"; }

# fixture | fail-on | expected rc | expected failed-count | expected annotations
while IFS='|' read -r fixture fail_on want_rc want_count want_annot; do
  run "$FX/$fixture" "$fail_on"
  got_count="$(out failed-count)"; got_annot="$(annots)"
  if [ "$rc" = "$want_rc" ] && [ "$got_count" = "$want_count" ] && [ "$got_annot" = "$want_annot" ]; then
    echo "ok   $fixture $fail_on -> rc=$rc failed-count=$got_count annotations=$got_annot"
  else
    echo "FAIL $fixture $fail_on -> rc=$rc (want $want_rc) failed-count='$got_count' (want '$want_count') annotations=$got_annot (want $want_annot)"
    fails=$((fails+1))
  fi
done <<'CASES'
results-insecure.json|high|1|19|19
results-insecure.json|medium|1|19|19
results-insecure.json|low|1|19|19
results-insecure.json|critical|0|19|19
results-insecure.json|none|0|19|19
results-clean.json|high|0|0|0
results-clean.json|none|0|0|0
CASES

# Invalid thresholds, including the moderate alias (dependency-review only).
for bad in bogus moderate; do
  run "$FX/results-insecure.json" "$bad"
  check "fail-on '$bad' rejected" grep -q "invalid fail-on-severity '$bad'" "$T/log"
  check "fail-on '$bad' exits 1" test "$rc" -eq 1
done

# Threshold boundary: one failed check blocks at high, not at critical.
jq '.results.failed_checks |= .[:1] | .summary.failed = 1' "$FX/results-insecure.json" > "$T/one.json"
run "$T/one.json" high
check "one finding blocks at high" test "$rc" -eq 1
run "$T/one.json" critical
check "one finding passes at critical" test "$rc" -eq 0
check "critical with findings explains it never blocks" grep -q '^::notice title=checkov::findings count as high' "$T/log"

# Annotation level: error when the gate blocks, warning when it does not.
run "$FX/results-insecure.json" high
check "blocking findings annotate as errors" grep -q '^::error file=infra/' "$T/log"
run "$FX/results-insecure.json" none
check "non-blocking findings annotate as warnings" grep -q '^::warning file=infra/' "$T/log"

# Annotation paths are repo-relative with no leading "./".
run "$FX/results-insecure.json" none .
check "directory '.' gives bare paths" grep -q '^::warning file=main.tf,' "$T/log"
run "$FX/results-insecure.json" none ./infra/
check "directory './infra/' gives infra/ paths" grep -q '^::warning file=infra/main.tf,' "$T/log"

# PR-controlled text cannot start a workflow command or add properties, in
# any field; a tab or empty field does not shift the others.
jq '.results.failed_checks[0] += {
      resource: "evil\n::add-mask::x%0A\r\tz",
      file_path: "/a,title=x:y.tf",
      file_line_range: ["1\n::x"],
      check_id: "CKV,title=z:1",
      check_name: "n\n::error::y"}
    | .results.failed_checks[1].resource = ""' \
  "$FX/results-insecure.json" > "$T/inject.json"
run "$T/inject.json" high
check "injected newline does not start a command" bash -c "! grep -qE '^::(add-mask|error::y)' '$T/log'"
check "message escapes newline, % and CR" grep -qF 'evil%0A::add-mask::x%250A%0D' "$T/log"
check "file, line and title properties escaped" grep -qF '::error file=infra/a%2Ctitle=x%3Ay.tf,line=1,title=checkov CKV%2Ctitle=z%3A1::' "$T/log"
check "check_name newline escaped" grep -qF 'n%0A::error::y' "$T/log"
check "empty resource keeps fields in place" bash -c "grep -E '^::error file=' '$T/log' | sed -n 2p | grep -qE '^::error file=infra/[^,]+,line=[0-9]+,title=checkov CKV_[A-Z0-9_]+::: '"

# Several frameworks: checkov writes an array of reports; counts add up.
jq -s '.' "$FX/results-insecure.json" "$FX/results-insecure.json" > "$T/multi.json"
run "$T/multi.json" high
check "array output: failed-count summed" test "$(out failed-count)" = 38
check "array output: blocks" test "$rc" -eq 1
jq -s '.' "$FX/results-clean.json" "$FX/results-insecure.json" > "$T/multi2.json"
run "$T/multi2.json" high
check "array output, clean first: failed-count 19" test "$(out failed-count)" = 19
check "array output, clean first: blocks" test "$rc" -eq 1

# No IaC found: checkov writes a bare summary. Pass with a warning.
echo '{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.3.25"}' > "$T/empty.json"
run "$T/empty.json" high
check "no IaC: passes" test "$rc" -eq 0
check "no IaC: warns" grep -q '^::warning title=checkov::no files of the selected frameworks' "$T/log"
check "no IaC: failed-count 0" test "$(out failed-count)" = 0

# Files checkov cannot parse are not scanned: block unless report-only.
jq '.results.failed_checks = [] | .summary.failed = 0 | .summary.parsing_errors = 2' "$FX/results-insecure.json" > "$T/parse.json"
run "$T/parse.json" high
check "parse errors block at high" test "$rc" -eq 1
check "parse errors annotated" grep -q '^::error title=checkov::checkov could not parse 2 file' "$T/log"
check "parsing-errors output" test "$(out parsing-errors)" = 2
run "$T/parse.json" none
check "parse errors pass at none" test "$rc" -eq 0
check "parse errors warn at none" grep -q '^::warning title=checkov::checkov could not parse 2 file' "$T/log"

# Valid JSON without usable counts fails closed, even at none.
printf '%s\n' '{}' > "$T/c1.json"; printf '%s\n' '[]' > "$T/c2.json"
printf '%s\n' '{"summary":{}}' > "$T/c3.json"
printf '%s\n' '{"summary":{"failed":"x","passed":1,"skipped":0}}' > "$T/c4.json"
jq -s '.' "$FX/results-insecure.json" "$T/c3.json" > "$T/c5.json"
for f in c1 c2 c3 c4 c5; do
  for t in none high; do
    run "$T/$f.json" "$t"
    check "$f ($(head -c 40 "$T/$f.json" | tr -d '\n')) fails closed at $t" grep -q '^::error title=checkov::unparsable checkov output' "$T/log"
    check "$f exits 1 at $t" test "$rc" -eq 1
  done
done

# Unreadable output fails closed, even at none.
printf '\n' > "$T/blank.json"; echo 'not json' > "$T/bad.json"
for f in blank bad missing; do
  run "$T/$f.json" none
  check "$f output fails closed" test "$rc" -ne 0
done
# API-key runs (#284): checkov attaches a severity; the gate honours it.
# Null or an unknown value counts as high.
sev() { jq --arg s "$1" '.results.failed_checks |= (.[:1] | map(.severity = (if $s == "null" then null else $s end))) | .summary.failed = 1' "$FX/results-insecure.json" > "$T/sev.json"; }
sev CRITICAL; run "$T/sev.json" critical
check "CRITICAL blocks at critical" test "$rc" -eq 1
check "severity shown in the title" grep -q '^::error file=infra/.*title=checkov CKV_[A-Z0-9_]* (critical)::' "$T/log"
check "no never-blocks notice on a rated run" bash -c "! grep -q '^::notice' '$T/log'"
sev LOW; run "$T/sev.json" high
check "LOW passes at high" test "$rc" -eq 0
check "LOW below the threshold is a warning" grep -q '^::warning file=infra/' "$T/log"
run "$T/sev.json" low
check "LOW blocks at low" test "$rc" -eq 1
sev MEDIUM; run "$T/sev.json" high
check "MEDIUM passes at high" test "$rc" -eq 0
run "$T/sev.json" medium
check "MEDIUM blocks at medium" test "$rc" -eq 1
sev INFO; run "$T/sev.json" high
check "unknown severity counts as high" test "$rc" -eq 1
jq '.results.failed_checks |= (.[:2] | .[0].severity = "LOW" | .[1].severity = "HIGH") | .summary.failed = 2' "$FX/results-insecure.json" > "$T/mixed.json"
run "$T/mixed.json" high
check "mixed: HIGH blocks at high" test "$rc" -eq 1
check "mixed: LOW still a warning" grep -q '^::warning file=infra/.*(low)::' "$T/log"

# helm and kustomize need their binary; without it checkov drops the
# framework silently (#284). A chart or overlay with no report blocks.
mkdir -p "$T/repo/chart" "$T/repo/overlay"
touch "$T/repo/chart/Chart.yaml" "$T/repo/overlay/kustomization.yaml"
run "$FX/results-clean.json" high "$T/repo" "terraform,helm"
check "helm asked, chart present, no helm report: blocks" test "$rc" -eq 1
check "helm asked, no report: says why" grep -q '^::error title=checkov::frameworks asks for helm' "$T/log"
run "$FX/results-clean.json" none "$T/repo" "terraform, helm"
check "helm missing: passes at none" test "$rc" -eq 0
check "helm missing: warns at none" grep -q '^::warning title=checkov::frameworks asks for helm' "$T/log"
jq '[., (.check_type = "helm")]' "$FX/results-clean.json" > "$T/helm.json"
run "$T/helm.json" high "$T/repo" "terraform,helm"
check "helm report present: passes" test "$rc" -eq 0
run "$FX/results-clean.json" high "$T/repo/chart/.." "terraform,kustomize"
check "kustomize asked, overlay present, no report: blocks" test "$rc" -eq 1
run "$T/empty.json" high "$T/repo/overlay" kustomize
check "kustomize, bare summary: blocks" test "$rc" -eq 1
run "$T/empty.json" high "$T/repo/chart/.." terraform
check "framework not asked: no coverage check" test "$rc" -eq 0
mkdir -p "$T/tf"
run "$T/empty.json" high "$T/tf" helm
check "helm asked, no chart: passes" test "$rc" -eq 0
rm -rf "$T"

echo "$fails failure(s)"
exit "$fails"
