#!/usr/bin/env bash
# Shared severity gate (issue #79). Inputs via env: FINDINGS_FILE, FORMAT,
# FAIL_ON, FAIL_ON_MALICIOUS (default true) and TOOL (annotation title,
# default severity-gate; osv-scanner passes its own name). Writes max-score,
# max-severity and malicious-count to GITHUB_OUTPUT. See docs/gate-policy.md.
#
# One job-level annotation per affected package with its advisory IDs and
# highest score: an error at or above the threshold, else a warning. Fails
# (exit 1) when any score is at or above FAIL_ON, or, with FAIL_ON_MALICIOUS,
# when any advisory is an OpenSSF malicious-package report (MAL-*): those
# carry no CVSS score, so a severity threshold alone never blocks them
# (issue #5).
#
# grype-json and trivy-json: scoring is described in the format branches below.
#
# osv-json: a group's score is its CVSS max_severity. When that is empty, a
# database_specific.severity label on any advisory in the group (GitHub
# advisories carry one) stands in at the threshold it names: CRITICAL 9.0,
# HIGH 7.0, MODERATE/MEDIUM 4.0, LOW 0.1. A group with neither scores 0 and
# its warning says it needs a manual review.
set -euo pipefail

RAW_MAL="${FAIL_ON_MALICIOUS:-true}"
FAIL_ON_MALICIOUS="$(tr '[:upper:]' '[:lower:]' <<<"${RAW_MAL}")"
case "${FAIL_ON_MALICIOUS}" in
  true|false) ;;
  *) echo "::error title=severity-gate::invalid fail-on-malicious '${RAW_MAL}': use true or false"; exit 1 ;;
esac
case "${FAIL_ON}" in
  critical) THRESH=9.0 ;;
  high)     THRESH=7.0 ;;
  medium|moderate) THRESH=4.0 ;;
  low)      THRESH=0.1 ;;
  none)     THRESH="" ;;
  *) echo "::error title=severity-gate::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac
# Keep the title to plain characters: it is a workflow-command property.
T="$(tr -cd 'A-Za-z0-9._ -' <<<"${TOOL:-severity-gate}")"
at_or_above() { [ -n "${THRESH}" ] && awk "BEGIN{exit !($1 >= ${THRESH})}"; }

# Package names and IDs come from the scanned PR's files: escape them as
# workflow-command data (%, CR, LF) so they cannot start a new command, and
# turn tabs into spaces so they cannot shift the fields read below.
ESC='def esc: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A") | gsub("\t"; " ");'

case "${FORMAT}" in
  osv-json)
    # shellcheck disable=SC2016  # jq variables, not shell
    SCORES='. as $pkg | [.groups[]? | if (.max_severity // "") != "" then (.max_severity | tonumber)
      else ([.ids[]? as $id | $pkg.vulnerabilities[]? | select(.id == $id) | .database_specific.severity // "" | ascii_upcase
             | {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 0.1}[.] // empty] | max // empty) end]'
    # Lines of "<max score>\t<package>\t<ids>\t<malicious ids>".
    ROWS="$(jq -r "${ESC} .results[]?.packages[]?
      | (.package.name | esc) as \$p
      | (${SCORES} | max // 0) as \$s
      | ([.vulnerabilities[]?.id | esc] | map(select(startswith(\"MAL-\")))) as \$mal
      | \"\(\$s)\t\(\$p)\t\([.vulnerabilities[]?.id | esc] | join(\",\"))\t\(\$mal | join(\",\"))\"" "${FINDINGS_FILE}")"
    MAX="$(jq "[.results[]?.packages[]? | ${SCORES}[]] | max // 0" "${FINDINGS_FILE}")"
    MAL="$(jq '[.results[]?.packages[]?.vulnerabilities[]?.id | select(startswith("MAL-"))] | length' "${FINDINGS_FILE}")" ;;
  grype-json)
    # A match's score is the highest CVSS base score on it or on its related
    # vulnerabilities (a GHSA often carries its CVE's score there); with none,
    # grype's severity label stands in at the threshold it names (Negligible
    # and Unknown score 0). Rows are per package, version and type, so
    # same-named packages from different ecosystems stay apart.
    SCORE='(([.vulnerability.cvss[]?, .relatedVulnerabilities[]?.cvss[]? | .metrics.baseScore | numbers] | max)
      // ({"Critical": 9.0, "High": 7.0, "Medium": 4.0, "Low": 0.1}[.vulnerability.severity // ""] // 0))'
    ROWS="$(jq -r "${ESC} [.matches[]? | {p: ((.artifact.name | esc) + \" \" + (.artifact.version | esc) + \" (\" + (.artifact.type | esc) + \")\"),
        id: (.vulnerability.id | esc), s: ${SCORE}}]
      | group_by(.p)[] | (map(.id) | unique) as \$ids
      | \"\(map(.s) | max)\t\(.[0].p)\t\(\$ids | join(\",\"))\t\(\$ids | map(select(startswith(\"MAL-\"))) | join(\",\"))\"" "${FINDINGS_FILE}")"
    # Not a grype result (no matches array): leave MAX unparsable so the gate fails closed.
    MAX="$(jq "if (.matches | type) == \"array\" then ([.matches[] | ${SCORE}] | max // 0) else \"invalid\" end" "${FINDINGS_FILE}")"
    MAL="$(jq '[.matches[]?.vulnerability.id | select(startswith("MAL-"))] | length' "${FINDINGS_FILE}")" ;;
  trivy-json)
    # A finding's score is the highest CVSS v3 or v4 base score any source
    # gives it (trivy keeps NVD, GHSA, vendor scores side by side); with none,
    # trivy's severity label stands in at the threshold it names (UNKNOWN
    # scores 0). Rows are per package, version and type, as for grype.
    SCORE='(([.CVSS[]? | .V3Score, .V40Score | numbers] | max)
      // ({"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 0.1}[.Severity // ""] // 0))'
    ROWS="$(jq -r "${ESC} [.Results[]? | .Type as \$t | .Vulnerabilities[]? | {p: ((.PkgName | esc) + \" \" + (.InstalledVersion | esc) + \" (\" + (\$t | esc) + \")\"),
        id: (.VulnerabilityID | esc), s: ${SCORE}}]
      | group_by(.p)[] | (map(.id) | unique) as \$ids
      | \"\(map(.s) | max)\t\(.[0].p)\t\(\$ids | join(\",\"))\t\(\$ids | map(select(startswith(\"MAL-\"))) | join(\",\"))\"" "${FINDINGS_FILE}")"
    # Not a trivy report (no SchemaVersion): leave MAX unparsable so the gate fails closed.
    MAX="$(jq "if has(\"SchemaVersion\") then ([.Results[]?.Vulnerabilities[]? | ${SCORE}] | max // 0) else \"invalid\" end" "${FINDINGS_FILE}")"
    MAL="$(jq '[.Results[]?.Vulnerabilities[]?.VulnerabilityID | select(startswith("MAL-"))] | length' "${FINDINGS_FILE}")" ;;
  *) echo "::error title=${T}::unknown findings format '${FORMAT}'"; exit 1 ;;
esac

# Job-level annotations: lockfiles have no reliable source-line mapping.
while IFS=$'\t' read -r sev pkg ids mal; do
  [ -n "${pkg:-}" ] || continue
  if [ -n "${mal}" ]; then
    echo "::error title=${T} (malicious)::${pkg}: ${mal} is an OpenSSF malicious-package report; remove the package and rotate any secret the install could read (${ids})"
  elif at_or_above "${sev}"; then
    echo "::error title=${T}::${pkg}: ${ids} (max CVSS ${sev})"
  elif [ "${sev}" = 0 ]; then
    echo "::warning title=${T}::${pkg}: ${ids} (score 0: no CVSS score, or a label that never blocks; review by hand)"
  else
    echo "::warning title=${T}::${pkg}: ${ids} (max CVSS ${sev})"
  fi
done <<< "${ROWS}"

# Fail closed if the findings file held no value to compare.
[[ "${MAX}" =~ ^[0-9]+(\.[0-9]+)?$ && "${MAL}" =~ ^[0-9]+$ ]] || { echo "::error title=${T}::unparsable findings file (max '${MAX}', malicious '${MAL}')"; exit 1; }

if   awk "BEGIN{exit !(${MAX} >= 9.0)}"; then MAXSEV=critical
elif awk "BEGIN{exit !(${MAX} >= 7.0)}"; then MAXSEV=high
elif awk "BEGIN{exit !(${MAX} >= 4.0)}"; then MAXSEV=medium
elif awk "BEGIN{exit !(${MAX} >= 0.1)}"; then MAXSEV=low
else MAXSEV=none; fi
{
  echo "max-score=${MAX}"
  echo "max-severity=${MAXSEV}"
  echo "malicious-count=${MAL}"
} >> "${GITHUB_OUTPUT}"
echo "Highest CVSS severity found: ${MAX} (${MAXSEV}); threshold '${FAIL_ON}'; malicious-package advisories: ${MAL}"

rc=0
if [ "${MAL}" -gt 0 ] && [ "${FAIL_ON_MALICIOUS}" = "true" ]; then
  echo "::error title=${T}::${MAL} malicious-package advisory(ies) (MAL-*): blocking regardless of fail-on-severity."
  rc=1
fi
if at_or_above "${MAX}"; then
  echo "::error title=${T}::findings at or above '${FAIL_ON}' severity (CVSS ${MAX})."
  rc=1
fi
exit "${rc}"
