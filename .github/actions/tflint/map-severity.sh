#!/usr/bin/env bash
# Map the canonical fail-on-severity (docs/gate-policy.md) to a tflint
# --minimum-failure-severity level. Input: env FAIL_ON and MIN_SEVERITY (the
# deprecated input, which wins when set). Writes "<level> <advisory>" to the
# file named by $1, where
# advisory=true means findings must not fail the job (none). Tested by
# tests/severity-mapping/run.sh.
set -euo pipefail
OUT="$1"
if [ -n "${MIN_SEVERITY:-}" ]; then
  echo "::warning title=tflint::minimum-failure-severity is deprecated and overrides fail-on-severity ('${FAIL_ON}'); using '${MIN_SEVERITY}'. Use fail-on-severity instead."
  echo "${MIN_SEVERITY} false" > "${OUT}"
  exit 0
fi
case "${FAIL_ON}" in
  critical|high)   echo "error false" > "${OUT}" ;;   # lint levels top out at error
  medium|moderate) echo "warning false" > "${OUT}" ;;
  low)             echo "notice false" > "${OUT}" ;;
  none)            echo "notice true" > "${OUT}" ;;
  *) echo "::error title=tflint::invalid fail-on-severity '${FAIL_ON}'"; exit 1 ;;
esac
