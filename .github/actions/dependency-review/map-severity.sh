#!/usr/bin/env bash
# Map the canonical fail-on-severity (docs/gate-policy.md) to the upstream
# dependency-review-action values. Input: env FAIL_ON. Writes upstream= and
# vulnerability-check= to GITHUB_OUTPUT. Tested by tests/severity-mapping/run.sh.
set -euo pipefail
case "${FAIL_ON}" in
  critical|high|low) up="${FAIL_ON}"; check=true ;;
  medium|moderate)   up="moderate";   check=true ;;
  # Upstream has no report-only mode that keeps the licence gate blocking,
  # so none turns the vulnerability check off.
  none)              up="low";        check=false ;;
  *) echo "::error title=dependency-review::invalid fail-on-severity '${FAIL_ON}'"; exit 1 ;;
esac
echo "upstream=${up}" >> "${GITHUB_OUTPUT}"
echo "vulnerability-check=${check}" >> "${GITHUB_OUTPUT}"
