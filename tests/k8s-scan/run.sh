#!/usr/bin/env bash
# shellcheck disable=SC2016  # check() evals its single-quoted condition
# Runs the k8s-scan composite's gates against recorded and synthetic trivy
# JSON result sets and asserts exit code, outputs and annotation shape.
# gate.sh: misconfigurations, secrets, scan errors, escaping. The image CVEs
# under <set>/images go through the shared severity-gate, as in action.yml.
# Executed in CI by the k8s-scan job and locally with: bash tests/k8s-scan/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
GATE="$ROOT/.github/actions/k8s-scan/gate.sh"
SEVGATE="$ROOT/.github/actions/severity-gate/gate.sh"
[ -f "$GATE" ] && [ -f "$SEVGATE" ] || { echo "FAIL: gate scripts missing"; exit 1; }
EMPTY="$(mktemp -d)"
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }

# set (- = empty dir) | fail-on | SCAN_ERRORS | IMAGE_MAX | rc | max-severity |
# critical/high/medium/low/secret counts | inline chart annotations | job-level overlay annotations
while IFS='|' read -r set fail_on errs imax want_rc want_max want_counts want_inline want_joblevel; do
  out="$(mktemp)"; log="$(mktemp)"
  dir="$HERE/fixtures/results/$set"; [ "$set" = - ] && dir="$EMPTY"
  ( cd "$ROOT" && GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY=/dev/null RESULTS_DIR="$dir" FAIL_ON="$fail_on" \
      SCAN_ERRORS="$errs" IMAGE_MAX="$imax" bash "$GATE" > "$log" 2>&1 ); rc=$?
  get() { grep "^$1=" "$out" | tail -1 | cut -d= -f2-; }
  got_max="$(get max-severity)"
  got_counts="$(get critical-count)/$(get high-count)/$(get medium-count)/$(get low-count)/$(get secret-count)"
  [ "$got_counts" = "////" ] && got_counts=""
  got_inline=$(grep -cE '^::(error|warning|notice) file=tests/k8s-scan/fixtures/charts/[a-z]+/(templates/deployment|values)\.yaml,line=[0-9]+,title=trivy (CRITICAL|HIGH|MEDIUM|LOW|secret) ' "$log")
  got_joblevel=$(grep -cE '^::(error|warning|notice) title=trivy (CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN) KSV-[0-9]+::.* in kustomize overlay ' "$log")
  if [ "$rc" = "$want_rc" ] && [ "$got_max" = "$want_max" ] && [ "$got_counts" = "$want_counts" ] && [ "$got_inline" = "$want_inline" ] && [ "$got_joblevel" = "$want_joblevel" ]; then
    echo "ok   $set $fail_on errors=$errs image=$imax -> rc=$rc max=$got_max counts=$got_counts inline=$got_inline job-level=$got_joblevel"
  else
    echo "FAIL $set $fail_on errors=$errs image=$imax -> rc=$rc (want $want_rc) max='$got_max' (want '$want_max') counts='$got_counts' (want '$want_counts') inline=$got_inline (want $want_inline) job-level=$got_joblevel (want $want_joblevel)"
    sed 's/^/     /' "$log"; fails=$((fails+1))
  fi
done <<'CASES'
insecure|critical|0||0|high|0/3/5/16/0|21|3
insecure|high|0||1|high|0/3/5/16/0|21|3
insecure|none|0||0|high|0/3/5/16/0|21|3
clean|high|0||0|medium|0/0/2/4/0|3|3
clean|medium|0||1|medium|0/0/2/4/0|3|3
clean|moderate|0||1|medium|0/0/2/4/0|3|3
clean|low|0||1|medium|0/0/2/4/0|3|3
clean|none|0||0|medium|0/0/2/4/0|3|3
clean|high|0|critical|0|critical|0/0/2/4/0|3|3
clean|high|0|low|0|medium|0/0/2/4/0|3|3
clean|none|1||1|medium|0/0/2/4/0|3|3
unknown|medium|0||0|low|0/0/0/0/0|0|1
unknown|low|0||1|low|0/0/0/0/0|0|1
secrets|critical|0||1|none|0/0/0/0/1|1|0
secrets|none|0||1|none|0/0/0/0/1|1|0
-|high|0||1|none|0/0/0/0/0|0|0
-|none|0||0|none|0/0/0/0/0|0|0
-|none|2||1|none|0/0/0/0/0|0|0
notjson|none|0||1|none|0/0/0/0/0|0|0
insecure|bogus|0||1|||0|0
CASES

# Hostile text in Target, ID, Title and Message stays inside one annotation.
log="$(mktemp)"
( cd "$ROOT" && GITHUB_OUTPUT=/dev/null GITHUB_STEP_SUMMARY=/dev/null RESULTS_DIR="$HERE/fixtures/results/hostile" FAIL_ON=high bash "$GATE" > "$log" 2>&1 ); rc=$?
check "hostile: gate fails at high (rc=$rc)" '[ "$rc" = 1 ]'
check "hostile: no forged command line" '! grep -qE "^::(error title=pwned|warning::forged)" "$log"'
check "hostile: message and target escaped" 'grep -qF "::error title=trivy HIGH KSV-0001%2Cx%3Ay::100%25 hostile: x%0A::error title=pwned::boom in kustomize overlay a,b:c%0A::warning::forged (rendered)" "$log"'
check "hostile: null message is still annotated" 'grep -qF "::notice title=trivy MEDIUM KSV-0002::No message:  in kustomize overlay" "$log"'
check "hostile: exactly 3 workflow commands (2 findings + 1 summary error)" '[ "$(grep -c "^::" "$log")" = 3 ]'

# Image CVEs: the merged images file through the shared severity-gate (CVSS).
for case in "insecure critical 1 critical" "clean high 0 none"; do
  read -r set fail_on want_rc want_max <<<"$case"
  merged="$(mktemp)"; out="$(mktemp)"
  jq -n '{SchemaVersion: 2, ArtifactName: "k8s-scan images", ArtifactType: "container_image", Results: [inputs | .Results[]?]}' "$HERE/fixtures/results/$set/images/"*.json > "$merged"
  GITHUB_OUTPUT="$out" FINDINGS_FILE="$merged" FORMAT=trivy-json FAIL_ON="$fail_on" TOOL="trivy image" bash "$SEVGATE" > /dev/null 2>&1; rc=$?
  got_max="$(grep '^max-severity=' "$out" | cut -d= -f2-)"
  check "images $set $fail_on -> rc=$rc max=$got_max" '[ "$rc" = "$want_rc" ] && [ "$got_max" = "$want_max" ]'
done

# Image refs come from parsed YAML, so no key spelling hides an image (images.sh).
YQ="${YQ:-$(command -v yq || true)}"
if [ -x "$YQ" ]; then
  # shellcheck disable=SC2034  # read by the check eval
  got="$(bash "$ROOT/.github/actions/k8s-scan/images.sh" "$YQ" "$HERE/fixtures/rendered/image-keys.yaml" | sort | paste -sd' ')"
  check "images.sh finds every image key spelling" '[ "$got" = "example.invalid/five example.invalid/four example.invalid/one:1 example.invalid/three:3 example.invalid/two:2" ]'
  check "images.sh fails on unparsable YAML" '! bash "$ROOT/.github/actions/k8s-scan/images.sh" "$YQ" "$HERE/fixtures/rendered/unparsable.yaml" > /dev/null 2>&1'
else
  echo "FAIL yq (mikefarah) not found: set YQ"; fails=$((fails+1))
fi

echo "$fails failure(s)"
exit "$fails"
