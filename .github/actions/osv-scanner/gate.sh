#!/usr/bin/env bash
# Annotate osv-scanner JSON results and enforce the gate (issue #5).
#
# Usage: gate.sh <osv.json> <critical|high|medium|low> <fail-on-malicious: true|false>
#
# One annotation per affected package with its advisory IDs and the highest
# score: an error at or above the threshold, else a warning. Fails (exit 1)
# when any score is at or above the fail-on-severity threshold, or, with
# fail-on-malicious, when any advisory is an OpenSSF malicious-package report
# (MAL-*): those carry no CVSS score, so a severity threshold alone never
# blocks them (plan Step 3: osv-scanner picks up the malicious-packages feed
# through osv.dev).
#
# A group's score is its CVSS max_severity. When that is empty, a
# database_specific.severity label on any advisory in the group (GitHub
# advisories carry one) stands in at the threshold it names: CRITICAL 9.0,
# HIGH 7.0, MODERATE/MEDIUM 4.0, LOW 0.1. A group with neither scores 0 and
# its warning says it needs a manual review.
set -euo pipefail

JSON="$1" FAIL_ON="$2" FAIL_ON_MALICIOUS="$(tr '[:upper:]' '[:lower:]' <<<"${3:-true}")"
case "${FAIL_ON_MALICIOUS}" in
  true|false) ;;
  *) echo "::error::invalid fail-on-malicious '${3}': use true or false"; exit 1 ;;
esac
case "${FAIL_ON}" in
  critical) THRESH=9.0 ;;
  high)     THRESH=7.0 ;;
  medium)   THRESH=4.0 ;;
  low)      THRESH=0.1 ;;
  *) echo "::error::invalid fail-on-severity '${FAIL_ON}'"; exit 1 ;;
esac

# shellcheck disable=SC2016  # jq variables, not shell
SCORES='. as $pkg | [.groups[]? | if (.max_severity // "") != "" then (.max_severity | tonumber)
  else ([.ids[]? as $id | $pkg.vulnerabilities[]? | select(.id == $id) | .database_specific.severity // "" | ascii_upcase
         | {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 0.1}[.] // empty] | max // empty) end]'

# Job-level annotations: lockfiles have no reliable source-line mapping.
# Package names and IDs come from the scanned PR's lockfiles: escape them as
# workflow-command data (%, CR, LF) so they cannot start a new command, and
# turn tabs into spaces so they cannot shift the fields read below.
ESC='def esc: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A") | gsub("\t"; " ");'
jq -r "${ESC} .results[]?.packages[]?
  | (.package.name | esc) as \$p
  | (${SCORES} | max // 0) as \$s
  | ([.vulnerabilities[]?.id | esc] | map(select(startswith(\"MAL-\")))) as \$mal
  | \"\(\$s)\t\(\$p)\t\([.vulnerabilities[]?.id | esc] | join(\",\"))\t\(\$mal | join(\",\"))\"" "${JSON}" \
  | while IFS=$'\t' read -r sev pkg ids mal; do
      if [ -n "${mal}" ]; then
        echo "::error title=osv-scanner (malicious)::${pkg}: ${mal} is an OpenSSF malicious-package report; remove the package and rotate any secret the install could read (${ids})"
      elif awk "BEGIN{exit !(${sev} >= ${THRESH})}"; then
        echo "::error title=osv-scanner::${pkg}: ${ids} (max CVSS ${sev})"
      else
        if [ "${sev}" = 0 ]; then
          echo "::warning title=osv-scanner::${pkg}: ${ids} (no CVSS score or severity label; review by hand)"
        else
          echo "::warning title=osv-scanner::${pkg}: ${ids} (max CVSS ${sev})"
        fi
      fi
    done

MAX="$(jq "[.results[]?.packages[]? | ${SCORES}[]] | max // 0" "${JSON}")"
MAL="$(jq '[.results[]?.packages[]?.vulnerabilities[]?.id | select(startswith("MAL-"))] | length' "${JSON}")"
# Fail closed if the scan output held no value to compare.
[[ "${MAX}" =~ ^[0-9]+(\.[0-9]+)?$ && "${MAL}" =~ ^[0-9]+$ ]] || { echo "::error::unparsable osv-scanner output (max '${MAX}', malicious '${MAL}')"; exit 1; }
echo "Highest CVSS severity found: ${MAX} (threshold ${THRESH} for '${FAIL_ON}'); malicious-package advisories: ${MAL}"
rc=0
if [ "${MAL}" -gt 0 ] && [ "${FAIL_ON_MALICIOUS}" = "true" ]; then
  echo "::error::${MAL} malicious-package advisory(ies) (MAL-*): blocking regardless of fail-on-severity."
  rc=1
fi
if awk "BEGIN{exit !(${MAX} >= ${THRESH})}"; then
  echo "::error::Dependency vulnerabilities at or above '${FAIL_ON}' severity (CVSS ${MAX})."
  rc=1
fi
exit "${rc}"
