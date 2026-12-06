#!/usr/bin/env bash
# Fails on dependencies with no detectable licence (null or NOASSERTION), which
# docs/license-policy.md denies. dependency-review-action only prints them, and
# does not post its PR comment for them, so this writes the step summary.
# GitHub Actions pins are skipped when no licence is found for them: the org
# actions allowlist governs them. A pin with a detected licence is still checked
# against allow-licenses by the action.
#   INVALID  the action's invalid-license-changes output (JSON), may be empty
set -euo pipefail

[ -n "${INVALID:-}" ] || exit 0
denied=$(jq -r '.unlicensed // [] | .[] | select(.package_url | startswith("pkg:githubactions/") | not)
  | "\(.name)@\(.version) (\(.package_url))"' <<<"$INVALID")
[ -n "$denied" ] || exit 0

mapfile -t deps <<<"$denied"
for dep in "${deps[@]}"; do
  echo "::error::dependency-review: $dep has no detectable licence. Denied by docs/license-policy.md; exempt its purl in allow-dependencies-licenses after review."
done
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Dependencies with no detectable licence"
    echo
    echo "docs/license-policy.md denies these until reviewed. Exempt a reviewed package by purl in \`allow-dependencies-licenses\`."
    echo
    printf -- '- %s\n' "${deps[@]}"
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit 1
