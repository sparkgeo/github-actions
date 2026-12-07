#!/usr/bin/env bash
# Runs the shared severity gate script against fixture findings
# files and asserts the exit code per fail-on-severity. Executed in CI by the
# severity-gate job and locally with: bash tests/severity-gate/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
GATE="$ROOT/.github/actions/severity-gate/gate.sh"
[ -f "$GATE" ] || { echo "FAIL: $GATE missing"; exit 1; }

fails=0
# fixture | format | fail-on | expected rc | expected max-severity output
while IFS='|' read -r fixture fmt fail_on want_rc want_sev; do
  out="$(mktemp)"; export GITHUB_OUTPUT="$out"; : > "$out"
  export FINDINGS_FILE="$HERE/fixtures/$fixture" FORMAT="$fmt" FAIL_ON="$fail_on"
  bash "$GATE" > /dev/null 2>&1; rc=$?
  got_sev="$(grep '^max-severity=' "$out" | cut -d= -f2-)"
  if [ "$rc" = "$want_rc" ] && [ "$got_sev" = "$want_sev" ]; then
    echo "ok   $fixture $fail_on -> rc=$rc max-severity=$got_sev"
  else
    echo "FAIL $fixture $fail_on -> rc=$rc (want $want_rc) max-severity='$got_sev' (want '$want_sev')"
    fails=$((fails+1))
  fi
done <<'CASES'
osv-empty.json|osv-json|critical|0|none
osv-empty.json|osv-json|low|0|none
osv-python-cvss-8.9.json|osv-json|critical|0|high
osv-python-cvss-8.9.json|osv-json|high|1|high
osv-python-cvss-8.9.json|osv-json|medium|1|high
osv-python-cvss-8.9.json|osv-json|none|0|high
osv-node-cvss-8.1.json|osv-json|critical|0|high
osv-node-cvss-8.1.json|osv-json|high|1|high
osv-node-cvss-8.1.json|osv-json|moderate|1|high
osv-node-cvss-8.1.json|osv-json|bogus|1|
osv-node-cvss-8.1.json|unknown-format|high|1|
grype-empty.json|grype-json|low|0|none
grype-vuln.json|grype-json|critical|0|high
grype-vuln.json|grype-json|high|1|high
grype-vuln.json|grype-json|medium|1|high
grype-vuln.json|grype-json|none|0|high
grype-label-only.json|grype-json|critical|1|critical
osv-python-cvss-8.9.json|grype-json|low|1|
trivy-empty.json|trivy-json|low|0|none
trivy-vuln.json|trivy-json|critical|0|high
trivy-vuln.json|trivy-json|high|1|high
trivy-vuln.json|trivy-json|none|0|high
osv-python-cvss-8.9.json|trivy-json|low|1|
CASES

# grype-json: scoring precedence, label values, boundaries, grouping and
# escaping, on single-match inputs built from the recorded fixture.
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
BASE="$HERE/fixtures/grype-vuln.json"
mk() {  # <name> <jq filter applied to the first match>
  jq -c --arg n "$1" ".matches |= [.[0] | del(.relatedVulnerabilities) | $2]" "$BASE" > "$TMPD/$1.json"
}
label() { echo ".vulnerability.cvss = [] | .vulnerability.severity = \"$1\""; }
cvss() { echo ".vulnerability.cvss = [$(printf '{"metrics":{"baseScore":%s}},' "$@" | sed 's/,$//')]"; }
mk cvss-over-label "$(cvss 9.8) | .vulnerability.severity = \"Medium\""
mk cvss-under-label "$(cvss 5.0) | .vulnerability.severity = \"Critical\""
mk cvss-second-highest "$(cvss 4.0 9.1)"
mk related-cvss "$(label Unknown) | .relatedVulnerabilities = [{\"cvss\":[{\"metrics\":{\"baseScore\":9.8}}]}]"
mk label-high "$(label High)"
mk label-medium "$(label Medium)"
mk label-low "$(label Low)"
mk label-negligible "$(label Negligible)"
mk label-unknown "$(label Unknown)"
mk cvss-6.9 "$(cvss 6.9)"
mk cvss-7.0 "$(cvss 7.0)"
mk mal ".vulnerability.id = \"MAL-2026-1\" | $(label Unknown)"
echo '{"matches": null}' > "$TMPD/matches-null.json"
# input | fail-on | expected rc | expected max-severity | expected max-score
while IFS='|' read -r input fail_on want_rc want_sev want_score; do
  out="$TMPD/out"; : > "$out"
  GITHUB_OUTPUT="$out" FINDINGS_FILE="$TMPD/$input.json" FORMAT=grype-json FAIL_ON="$fail_on" \
    bash "$GATE" > "$TMPD/log" 2>&1; rc=$?
  got_sev="$(grep '^max-severity=' "$out" | cut -d= -f2-)"
  got_score="$(grep '^max-score=' "$out" | cut -d= -f2-)"
  # Compare scores as numbers: jq versions print 5 or 5.0.
  if [ "$rc" = "$want_rc" ] && [ "$got_sev" = "$want_sev" ] \
     && { [ "$got_score$want_score" = "" ] || awk "BEGIN{exit !(${got_score:-x} == ${want_score:-y})}" 2>/dev/null; }; then
    echo "ok   $input $fail_on -> rc=$rc $got_sev $got_score"
  else
    echo "FAIL $input $fail_on -> rc=$rc (want $want_rc) '$got_sev' (want '$want_sev') '$got_score' (want '$want_score')"
    fails=$((fails+1))
  fi
done <<'GRYPE'
cvss-over-label|critical|1|critical|9.8
cvss-under-label|medium|1|medium|5
cvss-under-label|high|0|medium|5
cvss-second-highest|critical|1|critical|9.1
related-cvss|critical|1|critical|9.8
label-high|high|1|high|7
label-medium|medium|1|medium|4
label-medium|high|0|medium|4
label-low|low|1|low|0.1
label-negligible|low|0|none|0
label-unknown|low|0|none|0
cvss-6.9|high|0|medium|6.9
cvss-7.0|high|1|high|7
mal|none|1|none|0
matches-null|low|1||
GRYPE

check() {  # <description> <command...>
  if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails+1)); fi
}
run_grype() {  # <findings file> <fail-on>: annotations to $TMPD/log
  GITHUB_OUTPUT=/dev/null FINDINGS_FILE="$1" FORMAT=grype-json FAIL_ON="$2" TOOL=grype bash "$GATE" > "$TMPD/log" 2>&1
}
run_grype "$TMPD/matches-null.json" low
check "matches null fails closed" grep -q "unparsable findings file (max '\"invalid\"'" "$TMPD/log"
run_grype "$BASE" critical
check "one warning row per package" test "$(grep -c '^::warning title=grype::' "$TMPD/log")" = 2
check "urllib3 row keeps its own score" grep -q '^::warning title=grype::urllib3 1.26.5 (python): .* (max CVSS 8.9)$' "$TMPD/log"
check "requests row keeps its own score" grep -q '^::warning title=grype::requests 2.31.0 (python): .* (max CVSS 5.6)$' "$TMPD/log"
run_grype "$BASE" high
check "error row at the threshold" grep -q '^::error title=grype::urllib3 1.26.5 (python): ' "$TMPD/log"
jq -c '.matches[0].artifact.version = "2.0.0" | .matches[1].artifact.type = "npm"' "$BASE" > "$TMPD/split.json"
run_grype "$TMPD/split.json" critical
check "versions and ecosystems are separate rows" test "$(grep -c '^::warning title=grype::' "$TMPD/log")" = 4
jq -c '.matches[0].artifact.name = "evil\n::add-mask::x"' "$BASE" > "$TMPD/evil.json"
run_grype "$TMPD/evil.json" high
check "package names cannot start a workflow command" bash -c "! grep -q '^::add-mask::' '$TMPD/log' && grep -q '^::error title=grype::evil%0A::add-mask::x 1.26.5 (python): ' '$TMPD/log'"
# trivy-json: CVSS over label, label fallback, grouping and escaping, on
# inputs built from the recorded trivy rootfs fixture (idna 2.7).
TBASE="$HERE/fixtures/trivy-vuln.json"
run_trivy() {  # <findings file> <fail-on>: annotations to $TMPD/log, outputs to $TMPD/out
  : > "$TMPD/out"
  GITHUB_OUTPUT="$TMPD/out" FINDINGS_FILE="$1" FORMAT=trivy-json FAIL_ON="$2" TOOL=trivy bash "$GATE" > "$TMPD/log" 2>&1
}
run_trivy "$TBASE" critical
check "trivy: CVSS 7.5 (NVD) outranks the MEDIUM label" grep -q '^max-score=7.5$' "$TMPD/out"
check "trivy: one row per package" test "$(grep -c '^::warning title=trivy::idna 2.7 (python-pkg): CVE-2024-3651,CVE-2026-45409 (max CVSS 7.5)$' "$TMPD/log")" = 1
jq -c '.Results[0].Vulnerabilities |= map(del(.CVSS) | .Severity = "CRITICAL")' "$TBASE" > "$TMPD/t-label.json"
run_trivy "$TMPD/t-label.json" critical; rc=$?
check "trivy: label stands in without CVSS" test "$rc" = 1
jq -c '.Results[0].Vulnerabilities |= map(del(.CVSS) | .Severity = "UNKNOWN")' "$TBASE" > "$TMPD/t-unknown.json"
run_trivy "$TMPD/t-unknown.json" low
check "trivy: UNKNOWN scores 0 and asks for review" grep -q 'score 0: no CVSS score' "$TMPD/log"
jq -c '.Results[0].Vulnerabilities[0].PkgName = "evil\n::add-mask::x"' "$TBASE" > "$TMPD/t-evil.json"
run_trivy "$TMPD/t-evil.json" none
check "trivy: package names cannot start a workflow command" bash -c "! grep -q '^::add-mask::' '$TMPD/log' && grep -q 'evil%0A::add-mask::x 2.7' '$TMPD/log'"
echo '{"Results": []}' > "$TMPD/t-nosv.json"
run_trivy "$TMPD/t-nosv.json" low; rc=$?
check "trivy: no SchemaVersion fails closed" test "$rc" = 1
echo "$fails failure(s)"
exit "$fails"
