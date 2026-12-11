#!/usr/bin/env bash
# Runs the trivy-image composite's two gate steps against recorded trivy JSON
# output: summary.sh (counts, VEX notices, secret gate) and the shared
# severity-gate with format trivy-json (vulnerability gate). Asserts the
# combined exit code and outputs per fail-on-severity. Executed in CI by the
# Trivy Image job and locally with: bash tests/container-scan/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SUMMARY="$ROOT/.github/actions/trivy-image/summary.sh"
GATE="$ROOT/.github/actions/severity-gate/gate.sh"
for f in "$SUMMARY" "$GATE"; do [ -f "$f" ] || { echo "FAIL: $f missing"; exit 1; }; done

fails=0
# fixture | fail-on | summary.sh rc | gate.sh rc | max-severity | critical-count
while IFS='|' read -r fixture fail_on want_src want_grc want_max want_crit; do
  out="$(mktemp)"; log="$(mktemp)"; export GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY=/dev/null; : > "$out"
  export RESULTS_JSON="$HERE/fixtures/$fixture" FINDINGS_FILE="$HERE/fixtures/$fixture" FORMAT=trivy-json TOOL=trivy FAIL_ON="$fail_on"
  src=0; grc=0
  bash "$SUMMARY" > "$log" 2>&1 || src=1
  bash "$GATE" >> "$log" 2>&1 || grc=1
  got_max="$(grep '^max-severity=' "$out" | cut -d= -f2-)"
  got_crit="$(grep '^critical-count=' "$out" | cut -d= -f2-)"
  if [ "$src/$grc" = "$want_src/$want_grc" ] && [ "$got_max" = "$want_max" ] && [ "$got_crit" = "$want_crit" ]; then
    echo "ok   $fixture $fail_on -> summary=$src gate=$grc max=$got_max critical=$got_crit"
  else
    echo "FAIL $fixture $fail_on -> summary=$src gate=$grc (want $want_src/$want_grc) max='$got_max' (want '$want_max') critical='$got_crit' (want '$want_crit')"
    sed 's/^/     /' "$log" | head -20; fails=$((fails+1))
  fi
  rm -f "$out" "$log"
done <<'CASES'
results-alpine-3.18.0.json|critical|0|1|critical|3
results-alpine-3.18.0.json|high|0|1|critical|3
results-alpine-3.18.0.json|medium|0|1|critical|3
results-alpine-3.18.0.json|moderate|0|1|critical|3
results-alpine-3.18.0.json|low|0|1|critical|3
results-alpine-3.18.0.json|none|0|0|critical|3
results-chainguard-static.json|critical|0|0|none|0
results-chainguard-static.json|low|0|0|none|0
results-alpine-3.18.0.json|bogus|1|1||
results-alpine-3.18.0-vex.json|critical|0|1|critical|2
results-secret.json|critical|1|0|none|0
results-secret.json|none|1|0|none|0
missing.json|critical|1|1||
empty.json|critical|1|1||
not-json.json|critical|1|1||
CASES

# A secret's path comes from the image: it is escaped as workflow-command
# data, so a newline in it cannot start a second command.
out="$(mktemp)"; log="$(mktemp)"; : > "$out"
GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY=/dev/null RESULTS_JSON="$HERE/fixtures/results-secret.json" FAIL_ON=critical bash "$SUMMARY" > "$log" 2>&1
if grep -q '^secret-count=1$' "$out" \
   && grep -qF '::error title=trivy secret::aws-access-key-id: AWS Access Key ID 100%25 match in app/settings.env%0A::error title=pwned::injected:3' "$log" \
   && ! grep -q '^::error title=pwned' "$log"; then
  echo "ok   results-secret.json -> 1 secret, annotation escaped"
else
  echo "FAIL results-secret.json -> expected secret-count=1 and one escaped annotation"; sed 's/^/     /' "$log"; fails=$((fails+1))
fi
rm -f "$out" "$log"

# The VEX fixture marks busybox CVE-2022-48174 not_affected (issue #232): it is
# a notice and counted as suppressed, not gated.
out="$(mktemp)"; log="$(mktemp)"; : > "$out"
GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY=/dev/null RESULTS_JSON="$HERE/fixtures/results-alpine-3.18.0-vex.json" FAIL_ON=none bash "$SUMMARY" > "$log" 2>&1
if grep -q '^vex-suppressed-count=1$' "$out" && grep -q '::notice title=trivy VEX::CVE-2022-48174: busybox' "$log"; then
  echo "ok   results-alpine-3.18.0-vex.json -> 1 finding not affected per VEX"
else
  echo "FAIL results-alpine-3.18.0-vex.json -> expected vex-suppressed-count=1 and a VEX notice"; fails=$((fails+1))
fi
rm -f "$out" "$log"
# The trivy pin is recorded in four places (three composites and
# serverless-scan.yml); a bump must change all of them together.
PINNED=("$ROOT/.github/actions/trivy/action.yml" "$ROOT/.github/actions/trivy-image/action.yml" "$ROOT/.github/actions/k8s-scan/action.yml" "$ROOT/.github/workflows/serverless-scan.yml")
# lines starting "[" are other tools' recorded-hash tables (k8s-scan's yq), not the trivy pin
pins="$(grep -hv '^[[:space:]]*\[' "${PINNED[@]}" | grep -o '[0-9a-f]\{64\}' | sort -u | wc -l)"
vers="$(grep -hA2 -E '^  version:|^      trivy-version:' "${PINNED[@]}" | grep -o "default: [\"']\?[0-9.]*" | grep -o '[0-9.]*$' | sort -u | wc -l)"
if [ "$pins" = 1 ] && [ "$vers" = 1 ]; then
  echo "ok   trivy version and sha256 equal in the trivy, trivy-image and k8s-scan composites and serverless-scan.yml"
else
  echo "FAIL trivy pin differs across composites ($pins sha256 values, $vers versions)"; fails=$((fails+1))
fi
echo "$fails failure(s)"
exit "$fails"
