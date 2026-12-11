#!/usr/bin/env bash
# Runs the hadolint composite's digest check against fixture Dockerfiles and
# asserts the exit code, the number of violations, the unpinned-count output
# and, where given, the flagged line numbers.
# Executed in CI by the hadolint job and locally with:
#   bash tests/container-lint/run.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CHECK="$ROOT/.github/actions/hadolint/digest-check.py"
[ -f "$CHECK" ] || { echo "FAIL: $CHECK missing"; exit 1; }
F="$HERE/fixtures"

fails=0
# files | expected rc | expected violation count | expected lines (optional, comma-separated)
while IFS='|' read -r files want_rc want_count want_lines; do
  log="$(mktemp)"; out="$(mktemp)"; export GITHUB_OUTPUT="$out"; : > "$out"
  # shellcheck disable=SC2086  # the file list is meant to split
  python3 -I "$CHECK" $files > "$log" 2>&1; rc=$?
  got=$(grep -c '^::error ' "$log")
  reported="$(grep '^unpinned-count=' "$out" | cut -d= -f2-)"
  lines="$(grep -o ',line=[0-9]*,' "$log" | tr -dc '0-9\n' | paste -sd, -)"
  if [ "$rc" = "$want_rc" ] && [ "$got" = "$want_count" ] && [ "$reported" = "$want_count" ] \
     && { [ -z "$want_lines" ] || [ "$lines" = "$want_lines" ]; }; then
    echo "ok   ${files//$F\//} -> rc=$rc violations=$got${want_lines:+ lines=$lines}"
  else
    echo "FAIL ${files//$F\//} -> rc=$rc (want $want_rc) violations=$got reported=$reported (want $want_count) lines=$lines (want $want_lines)"
    sed 's/^/     /' "$log"; fails=$((fails+1))
  fi
  rm -f "$log" "$out"
done <<CASES
$F/good/Dockerfile|0|0|
$F/bad/Dockerfile|1|3|5,7,8
$F/good/Dockerfile $F/bad/Dockerfile|1|3|
$F/edge-good/Dockerfile|0|0|
$F/edge-bad/Dockerfile|1|6|4,5,7,8,9,12
$F/missing/Dockerfile|1|1|
CASES

# A Dockerfile symlinked out of the workspace and temp dirs is refused, not read.
esc_dir="$(mktemp -d)"; ln -s /etc/hostname "$esc_dir/Dockerfile"; log="$(mktemp)"
if GITHUB_OUTPUT=/dev/null python3 -I "$CHECK" "$esc_dir/Dockerfile" > "$log" 2>&1 || ! grep -q 'outside the workspace' "$log"; then
  echo "FAIL symlink out of the workspace was read"; sed 's/^/     /' "$log"; fails=$((fails+1))
else
  echo "ok   symlink out of the workspace refused"
fi
rm -rf "$esc_dir" "$log"
echo "$fails failure(s)"
exit "$fails"
