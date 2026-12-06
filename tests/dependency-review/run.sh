#!/usr/bin/env bash
# Unit checks for the dependency-review composite's scripts, and a drift check
# that docs/license-policy.md and examples/license.pre-commit-config.yaml list
# the same licence classes as licenses.sh. Run from the repo root.
set -uo pipefail

dir=.github/actions/dependency-review
fails=0
check() { # name, expected, actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1"; echo "  want: $2"; echo "  got:  $3"; fails=$((fails + 1)); fi
}

{ read -r ALLOWED; read -r NOTICE; } < <(bash "$dir/licenses.sh" --classes)

# licenses.sh
check "empty allow-licenses gives the allowed class" "$ALLOWED" "$(ALLOW='' bash "$dir/licenses.sh")"
check "spaces and commas only give the allowed class" "$ALLOWED" "$(ALLOW=' , ' bash "$dir/licenses.sh")"
check "caller list is kept" "MIT" "$(ALLOW='MIT' bash "$dir/licenses.sh")"
check "allow-with-notice appends the notice class" "$ALLOWED, $NOTICE" "$(WITH_NOTICE=true bash "$dir/licenses.sh")"
check "allow-with-notice false adds nothing" "$ALLOWED" "$(WITH_NOTICE=false bash "$dir/licenses.sh")"

# deny-unlicensed.sh: exit code, then error lines
deny() { INVALID="$1" GITHUB_STEP_SUMMARY="$summary" bash "$dir/deny-unlicensed.sh"; }
summary=$(mktemp)
out=$(deny ''); check "no output passes" "0" "$?"
out=$(deny '{"forbidden":[],"unresolved":[],"unlicensed":[]}'); check "no unlicensed passes" "0" "$?"
out=$(deny '{"unlicensed":[{"name":"o/a","version":"v1","package_url":"pkg:githubactions/o/a@v1"}]}')
check "unlicensed action pin passes" "0" "$?"
out=$(deny '{"unlicensed":[{"name":"left-pad","version":"1.0.0","package_url":"pkg:npm/left-pad@1.0.0"},{"name":"o/a","version":"v1","package_url":"pkg:githubactions/o/a@v1"}]}')
check "unlicensed package fails" "1" "$?"
check "error names the package only" "1" "$(grep -c '^::error::dependency-review: left-pad@1.0.0 (pkg:npm/left-pad@1.0.0)' <<<"$out")"
check "action pin not reported" "0" "$(grep -c 'pkg:githubactions' <<<"$out")"
check "summary lists the package" "- left-pad@1.0.0 (pkg:npm/left-pad@1.0.0)" "$(grep '^- ' "$summary")"
rm -f "$summary"

# Drift: the doc's class rows and the example hooks match licenses.sh.
check "doc allowed row" "1" "$(grep -cF "| **Allowed** | $ALLOWED |" docs/license-policy.md)"
notice_row=$(grep -F '| **Allowed with notice** |' docs/license-policy.md)
missing=""
for id in ${NOTICE//,/ }; do grep -qE "(^|[ (|,])${id//./\\.}[,) ]" <<<"$notice_row" || missing+=" $id"; done
check "doc notice row lists every notice id" "" "$missing"
semi="${ALLOWED//, /;}"
check "pip-licenses hook list" "1" "$(grep -cF -- "--allow-only=\"$semi;" examples/license.pre-commit-config.yaml)"
check "license-checker hook list" "1" "$(grep -cF -- "--onlyAllow \"$semi\"" examples/license.pre-commit-config.yaml)"

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed"; exit 1; }
