#!/usr/bin/env bash
# Gives every stack the pull request removed an empty head plan, so the diff
# prices its removal as a decrease (issue #287).
# Usage: removed.sh <head-root> <stacks.txt> <base-plans-dir> <head-plans-dir>
# A stack counts as removed when its directory is missing on the head ref and
# it has a plan on the base ref. Its empty plan has no resources, so the
# Infracost diff against the base breakdown is the whole base cost, negative.
set -euo pipefail

HEAD="${1:?head root}"; STACKS="${2:?stack list}"; BASE_PLANS="${3:?base plans}"; HEAD_PLANS="${4:?head plans}"
count=0
while IFS= read -r stack; do
  [ -n "${stack}" ] || continue
  case "/${stack}/" in
    */../*|//*) echo "::error title=infracost::stack path must be relative with no '..': ${stack}"; exit 2 ;;
  esac
  [ ! -d "${HEAD}/${stack}" ] && [ -f "${BASE_PLANS}/${stack}/plan.json" ] || continue
  mkdir -p "${HEAD_PLANS:?}/${stack}"
  # The shape of `tofu show -json` for a configuration with no resources.
  jq -n --arg v "$(jq -r '.terraform_version // "1.10.0"' "${BASE_PLANS}/${stack}/plan.json")" \
    '{format_version: "1.2", terraform_version: $v, planned_values: {root_module: {}},
      resource_changes: [], configuration: {root_module: {}}}' > "${HEAD_PLANS}/${stack}/plan.json"
  echo "::notice title=infracost::${stack} is removed by this pull request; priced as a removal"
  count=$((count + 1))
done < "${STACKS}"
echo "removed stacks priced: ${count}"
