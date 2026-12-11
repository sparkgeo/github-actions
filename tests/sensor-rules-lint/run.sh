#!/usr/bin/env bash
# sensor-rules-lint's no-enforcement gate (tetragon): an enforcement action
# written as a literal or folded block scalar, or in another case, in
# matchActions or matchReturnActions, still fails, and the check fails
# closed when PyYAML cannot be imported. Schema validation is stubbed out
# (tests/runtime-sensor covers it). Needs python3 with PyYAML.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
LINT="${ROOT}/.github/actions/sensor-rules-lint/lint.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
export SENSOR=tetragon ALLOW_ENFORCEMENT=false SCHEMA_DIR="${WORK}" KUBECONFORM=true
fail=0

policy() {  # <name> <selector key> <action block, indented for the list item>
  mkdir -p "${WORK}/$1"
  { printf 'apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: t\nspec:\n  kprobes:\n    - call: fd_install\n      selectors:\n        - %s:\n' "$2"; printf '%s\n' "$3"; } > "${WORK}/$1/p.yaml"
}
case_() {  # <name> <expected rc> <text the log must contain>
  rc=0
  RULES_DIR="${WORK}/$1" bash "${LINT}" > "${WORK}/$1.log" 2>&1 || rc=$?
  if [ "${rc}" = "$2" ] && { [ -z "$3" ] || grep -qF -- "$3" "${WORK}/$1.log"; }; then echo "ok: $1"; else echo "FAIL: $1 (rc ${rc}, want $2 and '$3')"; cat "${WORK}/$1.log"; fail=1; fi
}

policy literal matchActions $'            - action: |-\n                Sigkill'
policy literal-keep matchActions $'            - action: |\n                Sigkill'
policy folded-return matchReturnActions $'            - action: >\n                Override'
policy folded-keep-return matchReturnActions $'            - action: >+\n                NotifyEnforcer\n'
policy lowercase matchActions '            - action: sigkill'
policy post matchActions '            - action: Post'

case_ literal 1 "enforcement action Sigkill is Advanced tier only"
case_ literal-keep 1 "enforcement action Sigkill is Advanced tier only"
case_ folded-return 1 "enforcement action Override is Advanced tier only"
case_ folded-keep-return 1 "enforcement action NotifyEnforcer is Advanced tier only"
case_ lowercase 1 "enforcement action sigkill is Advanced tier only"
case_ post 0 ""

# No PyYAML: python3 -S drops site-packages, so `import yaml` fails and the gate must not pass.
mkdir -p "${WORK}/bin"
printf '#!/bin/sh\nexec %q -S "$@"\n' "$(command -v python3)" > "${WORK}/bin/python3"
chmod +x "${WORK}/bin/python3"
if "${WORK}/bin/python3" -I -c 'import yaml' 2> /dev/null; then
  echo "skip: no-pyyaml (PyYAML is importable without site-packages here)"
else
  PATH="${WORK}/bin:${PATH}" case_ post 1 "PyYAML is required"
fi

exit "${fail}"
