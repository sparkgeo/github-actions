#!/usr/bin/env bash
# Lists the stacks a pull request changes, for Terramate repos (issue #287).
# Usage: stacks.sh <head-root> <base-root> <base-sha> <out-file> <removed-file>
# out-file, sorted and unique: the stacks Terramate lists as changed on the
# head ref, plus every stack that exists on the base ref but no longer on the
# head ref (Terramate cannot list a stack the head ref deleted).
# removed-file: those removed stacks alone. The head ref does not plan them
# (their directory may be gone, or hold only nested stacks now), and
# removed.sh prices each against an empty plan.
# When the base ref cannot be listed (a Terramate version its config
# rejects, for example), removed stacks are left out with a warning.
set -euo pipefail

HEAD="${1:?head root}"; BASE="${2:?base root}"; BASE_SHA="${3:?base sha}"; OUT="${4:?out file}"; REMOVED="${5:?removed file}"
TERRAMATE="${TERRAMATE:-terramate}"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

"${TERRAMATE}" -C "${HEAD}" list --changed --git-change-base "${BASE_SHA}" > "${tmp}/changed"
"${TERRAMATE}" -C "${HEAD}" list | sort -u > "${tmp}/head"
if "${TERRAMATE}" -C "${BASE}" list > "${tmp}/base.raw"; then
  sort -u "${tmp}/base.raw" > "${tmp}/base"
  comm -23 "${tmp}/base" "${tmp}/head" | sed '/^$/d' > "${REMOVED}"
else
  echo "::warning title=infracost::terramate could not list the base ref's stacks; stacks this pull request deletes are not priced"
  : > "${REMOVED}"
fi
sort -u "${tmp}/changed" "${REMOVED}" | sed '/^$/d' > "${OUT}"
echo "stacks: $(sed '/^$/d' "${tmp}/changed" | wc -l) changed on the head ref, $(wc -l < "${REMOVED}") removed by it"
while IFS= read -r s; do echo "removed: ${s}"; done < "${REMOVED}"
