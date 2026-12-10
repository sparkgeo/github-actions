#!/usr/bin/env bash
# Runs the semgrep composite's gate script against recorded semgrep JSON
# output and asserts the exit code per fail-on-severity. Executed in CI by
# the sast-precommit job and locally with: bash tests/sast-precommit/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
GATE="$ROOT/.github/actions/semgrep/gate.sh"
[ -f "$GATE" ] || { echo "FAIL: $GATE missing"; exit 1; }

fails=0
# fixture | fail-on | rc | max-severity | annotations | critical/error/warning/info counts | USE_SECURITY_SEVERITY (default false)
while IFS='|' read -r fixture fail_on want_rc want_max want_annot want_counts use_ss; do
  out="$(mktemp)"; log="$(mktemp)"; summary="$(mktemp)"
  export GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" RESULTS_JSON="$HERE/fixtures/$fixture" FAIL_ON="$fail_on" USE_SECURITY_SEVERITY="${use_ss:-false}"
  : > "$out"
  bash "$GATE" > "$log" 2>&1; rc=$?
  got_max="$(grep '^max-severity=' "$out" | cut -d= -f2-)"
  got_annot=$(grep -cE '^::(error|warning|notice) file=' "$log")
  got_counts="$(for k in critical error warning info; do grep "^$k-count=" "$out" | cut -d= -f2; done | paste -sd/)"
  if [ "$rc" = "$want_rc" ] && [ "$got_max" = "$want_max" ] && [ "$got_annot" = "$want_annot" ] && [ "$got_counts" = "$want_counts" ]; then
    echo "ok   $fixture $fail_on -> rc=$rc max=$got_max annotations=$got_annot counts=$got_counts"
  else
    echo "FAIL $fixture $fail_on -> rc=$rc (want $want_rc) max='$got_max' (want '$want_max') annotations=$got_annot (want $want_annot) counts='$got_counts' (want '$want_counts')"; fails=$((fails+1))
  fi
done <<'CASES'
results-insecure.json|critical|0|high|3|0/1/2/0
results-insecure.json|high|1|high|3|0/1/2/0
results-insecure.json|medium|1|high|3|0/1/2/0
results-insecure.json|low|1|high|3|0/1/2/0
results-insecure.json|none|0|high|3|0/1/2/0
results-warning-only.json|high|0|medium|1|0/0/1/0
results-warning-only.json|medium|1|medium|1|0/0/1/0
results-warning-only.json|moderate|1|medium|1|0/0/1/0
results-info-only.json|medium|0|low|1|0/0/0/1
results-info-only.json|low|1|low|1|0/0/0/1
results-new-levels.json|critical|1|critical|4|1/2/1/1
results-new-levels.json|none|0|critical|4|1/2/1/1
results-parse-error.json|high|0|none|0|0/0/0/0
results-nothing-scanned.json|high|1|none|0|0/0/0/0
results-nothing-scanned.json|none|0|none|0|0/0/0/0
results-clean.json|high|0|none|0|0/0/0/0
results-security-severity.json|high|1|critical|3|1/3/0/0|true
results-security-severity.json|high|1|high|3|0/1/1/1|false
results-clean.json|none|0|none|0|0/0/0/0
results-insecure.json|bogus|1||0|
missing.json|high|1||0|
empty.json|high|1||0|
not-json.json|high|1||0|
CASES

# Annotation kinds follow the mapping, and the parse-error warning shows.
log="$(mktemp)"
GITHUB_OUTPUT=/dev/null GITHUB_STEP_SUMMARY=/dev/null RESULTS_JSON="$HERE/fixtures/results-insecure.json" FAIL_ON=none bash "$GATE" > "$log" 2>&1
if [ "$(grep -oE '^::(error|warning|notice)' "$log" | paste -sd,)" = "::error,::warning,::warning" ] \
   && grep -q '^::error file=tests/sast-precommit/fixtures/insecure/app.py,line=11,title=semgrep subprocess-shell-true::' "$log"; then
  echo "ok   annotation kinds and fields"
else
  echo "FAIL annotation kinds and fields"; cat "$log"; fails=$((fails+1))
fi
GITHUB_OUTPUT=/dev/null GITHUB_STEP_SUMMARY=/dev/null RESULTS_JSON="$HERE/fixtures/results-parse-error.json" FAIL_ON=high bash "$GATE" > "$log" 2>&1
if grep -q '^::warning title=semgrep::semgrep reported 1 error(s)' "$log"; then
  echo "ok   parse-error warning"
else
  echo "FAIL parse-error warning"; fails=$((fails+1))
fi

# A CR or LF in a scanned path or message must arrive escaped, never as a
# new workflow command.
GITHUB_OUTPUT=/dev/null GITHUB_STEP_SUMMARY=/dev/null RESULTS_JSON="$HERE/fixtures/results-injection.json" FAIL_ON=none bash "$GATE" > "$log" 2>&1
if ! tr '\r' '\n' < "$log" | grep -qE '^::(notice|error) title=(forged|pwned)' \
   && grep -qF 'file=evil%0D%3A%3Anotice title=forged%3A%3Ax%2Cy.py,' "$log" \
   && grep -qF '::msg%0D::error title=pwned::injected 100%25' "$log"; then
  echo "ok   annotation escaping"
else
  echo "FAIL annotation escaping"; cat -A "$log"; fails=$((fails+1))
fi

echo "$fails failure(s)"
exit "$fails"
