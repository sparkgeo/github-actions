#!/usr/bin/env bash
# Check the plan bundle the price job downloads (#287).
# Usage: bundle-check.sh <bundle-dir>
#
# The bundle comes from the plan job, which ran PR code. Accept only regular
# files and directories, stack names plan.sh would accept, and plan.json
# files that parse as JSON objects. Exits 1 on the first problem.
set -euo pipefail
B="${1:?usage: bundle-check.sh <bundle-dir>}"
# shellcheck source=.github/actions/infracost/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ -f "${B}/stacks.txt" ] || { echo "::error title=infracost::the plan bundle has no stacks.txt"; exit 1; }
if [ -n "$(find "${B}" ! -type f ! -type d)" ]; then
  echo "::error title=infracost::the plan bundle holds something other than files and directories"; exit 1
fi
while IFS= read -r stack; do [ -z "${stack}" ] || check_stack "${stack}"; done < "${B}/stacks.txt"
while IFS= read -r -d '' p; do
  jq -e 'type == "object"' "${p}" > /dev/null 2>&1 || { echo "::error title=infracost::${p#"${B}"/} is not a JSON object"; exit 1; }
done < <(find "${B}" -name plan.json -print0)
echo "plan bundle checked"
