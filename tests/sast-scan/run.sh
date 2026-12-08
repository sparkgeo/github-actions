#!/usr/bin/env bash
# Runs the codeql-gate composite's gate script against CodeQL-shaped SARIF
# fixtures and asserts exit code, max-severity, annotation count and the
# per-severity counts per fail-on-severity. Executed in CI by the CodeQL job
# and locally with: bash tests/sast-scan/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
GATE="$ROOT/.github/actions/codeql-gate/gate.sh"
FX="$HERE/fixtures"
[ -f "$GATE" ] || { echo "FAIL: $GATE missing"; exit 1; }

# score:<n> writes a one-result SARIF in CodeQL's real shape (rule in
# tool.extensions, referenced by toolComponent.index) with that score.
gen_score() {
  jq --arg s "$1" '.runs[0].tool.extensions[1].rules[0].properties["security-severity"] = $s
    | .runs[0].results = [.runs[0].results[0]]' "$FX/results-insecure-extensions.sarif"
}

fails=0
run_case() { # fixture fail_on -> sets rc, out, log
  out="$(mktemp)"; log="$(mktemp)"; summary="$(mktemp)"; sdir="$(mktemp -d)"
  export GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" SARIF_DIR="$sdir" FAIL_ON="$2"
  case "$1" in
    -) ;;                                         # empty directory: no SARIF at all
    score:*) gen_score "${1#score:}" > "$sdir/python.sarif" ;;
    two) cp "$FX/results-insecure.sarif" "$sdir/python.sarif"; cp "$FX/results-insecure-extensions.sarif" "$sdir/actions.sarif" ;;
    *) cp "$FX/$1" "$sdir/python.sarif" ;;
  esac
  bash "$GATE" > "$log" 2>&1; rc=$?
}
get() { grep "^$1=" "$out" | cut -d= -f2-; }

# fixture | fail-on | rc | max-severity | file annotations | critical/high/medium/low/info
while IFS='|' read -r fixture fail_on want_rc want_max want_annot want_counts; do
  run_case "$fixture" "$fail_on"
  got_max="$(get max-severity)"
  got_annot=$(grep -cE '^::(error|warning|notice) file=' "$log")
  got_counts="$(get critical-count)/$(get high-count)/$(get medium-count)/$(get low-count)/$(get info-count)"
  [ "$want_counts" = "-" ] && got_counts="-"
  if [ "$rc" = "$want_rc" ] && [ "$got_max" = "$want_max" ] && [ "$got_annot" = "$want_annot" ] && [ "$got_counts" = "$want_counts" ]; then
    echo "ok   $fixture $fail_on -> rc=$rc max=$got_max annotations=$got_annot counts=$got_counts"
  else
    echo "FAIL $fixture $fail_on -> rc=$rc (want $want_rc) max='$got_max' (want '$want_max') annotations=$got_annot (want $want_annot) counts=$got_counts (want $want_counts)"; fails=$((fails+1))
    sed 's/^/     /' "$log"
  fi
done <<'CASES'
results-insecure.sarif|critical|1|critical|4|1/1/1/0/1
results-insecure.sarif|high|1|critical|4|1/1/1/0/1
results-insecure.sarif|medium|1|critical|4|1/1/1/0/1
results-insecure.sarif|low|1|critical|4|1/1/1/0/1
results-insecure.sarif|none|0|critical|4|1/1/1/0/1
results-insecure-extensions.sarif|high|1|critical|4|1/1/1/0/1
results-insecure-extensions.sarif|none|0|critical|4|1/1/1/0/1
two|high|1|critical|8|2/2/2/0/2
results-quality-only.sarif|high|0|none|1|0/0/0/0/1
results-quality-only.sarif|low|0|none|1|0/0/0/0/1
results-clean.sarif|high|0|none|0|0/0/0/0/0
score:9.0|critical|1|critical|1|1/0/0/0/0
score:8.9|critical|0|high|1|0/1/0/0/0
score:7.0|high|1|high|1|0/1/0/0/0
score:6.9|high|0|medium|1|0/0/1/0/0
score:4.0|medium|1|medium|1|0/0/1/0/0
score:4.0|moderate|1|medium|1|0/0/1/0/0
score:3.9|medium|0|low|1|0/0/0/1/0
score:0.1|low|1|low|1|0/0/0/1/0
score:0|low|0|none|1|0/0/0/0/1
score:High|none|1|none|0|0/0/0/0/0
results-bad-score.sarif|high|1|none|0|0/0/0/0/0
-|high|1|none|0|0/0/0/0/0
-|none|0|none|0|0/0/0/0/0
not-sarif.sarif|high|1|none|0|0/0/0/0/0
broken.sarif|none|1|none|0|0/0/0/0/0
results-insecure.sarif|bogus|1||0|-
CASES

check() { # description, condition
  if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails+1)); fi
}
# shellcheck disable=SC2016  # check() evaluates its condition later
{
  run_case results-insecure-extensions.sarif high
  check "extension-shaped SARIF annotates the critical rule as an error" 'grep -q "^::error file=.*title=codeql critical py/command-line-injection::" "$log"'
  check "medium results annotate as warnings" 'grep -q "^::warning file=.*title=codeql medium " "$log"'
  run_case results-injection.sarif none
  check "annotation escapes CR, LF, % and tab in the message" 'grep -q "evil%0D%0A::notice::forged 100%25 done TAB \[python\]$" "$log"'
  check "annotation escapes , and : in the file property" 'grep -q "file=src/a%2Cb%3Ac.py,line=" "$log"'
  check "no forged workflow command line" '! grep -q "^::notice::forged" "$log"'
  run_case results-bad-score.sarif none
  check "non-numeric score fails closed with an error" 'grep -q "security-severity that is not a number" "$log"'
  check "non-numeric score is never run as awk code" '[ ! -e /tmp/pwn ]'
  run_case - high
  check "no SARIF explains why it failed" 'grep -q "^::error title=codeql::no SARIF files found" "$log"'
  run_case results-insecure.sarif bogus
  check "invalid threshold names the bad value" 'grep -q "invalid fail-on-severity .bogus." "$log"'
}

echo "$fails failure(s)"
exit "$fails"
