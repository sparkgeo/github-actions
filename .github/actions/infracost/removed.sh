#!/usr/bin/env bash
# Gives every stack the pull request removed an empty head plan, so the diff
# prices its removal as a decrease (issue #287).
# Usage: removed.sh <removed.txt> <base-plans-dir> <head-plans-dir>
# removed.txt comes from stacks.sh (or, without Terramate, the directory
# input when the head ref deleted it). An empty plan has no resources, so the
# Infracost diff against the base breakdown is the stack's whole base cost,
# negative. A removed stack with no base plan has nothing to price.
set -euo pipefail

# shellcheck source=.github/actions/infracost/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
REMOVED="${1:?removed list}"; BASE_PLANS="${2:?base plans}"; HEAD_PLANS="${3:?head plans}"
count=0
while IFS= read -r stack; do
  [ -n "${stack}" ] || continue
  check_stack "${stack}"
  base="${BASE_PLANS}/${stack}/plan.json"
  if [ ! -f "${base}" ]; then
    echo "::notice title=infracost::${stack} is removed by this pull request but has no base plan; nothing to price"
    continue
  fi
  mkdir -p "${HEAD_PLANS:?}/${stack}"
  # The shape of `tofu show -json` for a configuration with no resources.
  jq -n --arg v "$(jq -r '.terraform_version // "1.10.0"' "${base}")" \
    '{format_version: "1.2", terraform_version: $v, planned_values: {root_module: {}},
      resource_changes: [], configuration: {root_module: {}}}' > "${HEAD_PLANS}/${stack}/plan.json"
  echo "::notice title=infracost::${stack} is removed by this pull request; priced as a removal"
  count=$((count + 1))
done < "${REMOVED}"
echo "removed stacks priced: ${count}"
