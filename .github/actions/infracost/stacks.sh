#!/usr/bin/env bash
# Lists the stacks a pull request changes, for Terramate repos (issue #287).
# Usage: stacks.sh <head-root> <base-root> <base-sha> <out-file>
# Writes, sorted and unique: the stacks Terramate lists as changed on the
# head ref, plus every stack that exists on the base ref but no longer on the
# head ref (Terramate cannot list a stack the head ref deleted). plan.sh then
# plans a removed stack on the base ref only, and removed.sh prices it
# against an empty plan.
set -euo pipefail

HEAD="${1:?head root}"; BASE="${2:?base root}"; BASE_SHA="${3:?base sha}"; OUT="${4:?out file}"
TERRAMATE="${TERRAMATE:-terramate}"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

"${TERRAMATE}" -C "${HEAD}" list --changed --git-change-base "${BASE_SHA}" > "${tmp}/changed"
"${TERRAMATE}" -C "${HEAD}" list | sort -u > "${tmp}/head"
"${TERRAMATE}" -C "${BASE}" list | sort -u > "${tmp}/base"
comm -23 "${tmp}/base" "${tmp}/head" > "${tmp}/removed"
sort -u "${tmp}/changed" "${tmp}/removed" | sed '/^$/d' > "${OUT}"
echo "stacks: $(wc -l < "${tmp}/changed") changed on the head ref, $(wc -l < "${tmp}/removed") removed by it"
