#!/usr/bin/env bash
# Run osv-scanner twice (SARIF for upload, JSON for ../severity-gate/gate.sh)
# and write the
# output paths to GITHUB_OUTPUT (issue #5).
#
# Usage: scan.sh <osv-scanner binary> <directory> <out dir>
#
# osv-scanner exit codes (v2): 0 clean, 1 vulnerabilities found (output still
# written), 128 no package sources found (nothing written). The gate applies the
# severity threshold, so 0 and 1 both continue. 128 gives an empty result, a
# warning, and no SARIF upload. Anything else, or 0/1 with no output file, is
# an error: the gate must not pass on a scan that did not run.
set -euo pipefail

OSV="$1" DIRECTORY="$2" OUT="$3"
SARIF="${OUT}/osv.sarif" JSON="${OUT}/osv.json"
[ -d "${DIRECTORY}" ] || { echo "::error title=osv-scanner::directory '${DIRECTORY}' does not exist"; exit 1; }
rm -f "${SARIF}" "${JSON}"

empty=0
run_scan() {
  local fmt="$1" out="$2" rc=0
  # dep-scan-app.yml checks this repository out to .sparkgeo-github-actions;
  # its lockfiles are not the caller's dependencies.
  "${OSV}" scan source -r --experimental-exclude=.sparkgeo-github-actions \
    --format "${fmt}" --output-file "${out}" "${DIRECTORY}" || rc=$?
  case "${rc}" in
    0|1) [ -s "${out}" ] || { echo "::error title=osv-scanner::exit ${rc} but no ${fmt} output written"; return 1; } ;;
    128) empty=1 ;;
    *) echo "::error title=osv-scanner::scan failed with exit code ${rc}"; return "${rc}" ;;
  esac
}
run_scan sarif "${SARIF}"
run_scan json "${JSON}"
if [ "${empty}" -eq 1 ]; then
  echo "::warning title=osv-scanner::no package sources found under '${DIRECTORY}'; nothing was scanned. Check the directory input if this repository has dependencies."
  echo '{"results":[]}' > "${JSON}"
  SARIF=""
fi
scanned=true
[ "${empty}" -eq 0 ] || scanned=false
{
  echo "sarif=${SARIF}"
  echo "json=${JSON}"
  echo "scanned=${scanned}"
} >> "${GITHUB_OUTPUT}"
