#!/usr/bin/env bash
# VEX report for the grype composite (issue #232). Env: RESULTS (grype -o json
# file from a scan run with --vex), VEX (the OpenVEX document grype was given).
# grype moves the matches a not_affected or fixed statement covers to
# ignoredMatches, so the shared severity-gate never sees them; this lists them
# as notices. It warns about statements that cover nothing: stale ones (grype
# reports none of their IDs) and not_affected or fixed ones grype did not
# apply (the match still counts, usually because the product is not the
# package URL from the SBOM or the aliases lack the ID grype reports). It never
# fails on findings. Outputs: vex-suppressed-count, vex-stale-count (stale
# plus not applied).
set -euo pipefail

: "${RESULTS:?}" "${VEX:?}"
GITHUB_OUTPUT="${GITHUB_OUTPUT:-/dev/null}"
GITHUB_STEP_SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
# Names and IDs come from the scanned SBOM and the statements: escape them as
# workflow-command data so they cannot start a new command.
ESC='def esc: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A") | gsub("\t"; " ");'

# jq runs first, into files: a jq error inside a process substitution would
# not stop the script.
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
jq -r "${ESC}"' .ignoredMatches[]? | . as $m | (.appliedIgnoreRules[]? | select(.namespace == "vex")) as $rule
  | [$m.vulnerability.id, $m.vulnerability.severity, $m.artifact.name, $m.artifact.version, ($rule["vex-status"] // "not_affected")]
  | map(esc) | "\(.[0:4] | join(" ")): \(.[4]) per VEX"' "${RESULTS}" > "${TMP}/suppressed"
# IDs a statement can match: the vulnerability name and its aliases.
jq -r --slurpfile r "${RESULTS}" "${ESC}"'
  def ids(m): m | .vulnerability.id, .relatedVulnerabilities[]?.id;
  ([ids($r[0].ignoredMatches[]? | select(any(.appliedIgnoreRules[]?; .namespace == "vex")))]) as $applied
  | ([ids($r[0].matches[]?), ids($r[0].ignoredMatches[]?)]) as $seen
  | .statements[] | ([.vulnerability.name] + (.vulnerability.aliases // [])) as $mine
  | def hit(set): $mine | any(. as $i | set | index($i));
  if hit($seen) | not then "stale\t\(.vulnerability.name | esc)"
  elif (.status == "not_affected" or .status == "fixed") and (hit($applied) | not) then "unapplied\t\(.vulnerability.name | esc)"
  else empty end' "${VEX}" > "${TMP}/stale"

SUPPRESSED=0
while IFS= read -r line; do
  SUPPRESSED=$((SUPPRESSED + 1))
  echo "::notice title=grype::${line}"
done < "${TMP}/suppressed"

STALE=0
while IFS=$'\t' read -r kind name; do
  STALE=$((STALE + 1))
  if [ "${kind}" = stale ]; then
    echo "::warning title=grype::VEX statement ${name} matches no finding grype reports; it is stale (remove it, or fix its product purl or aliases)"
  else
    echo "::warning title=grype::VEX statement ${name} was not applied: grype still counts the match (set the product to the package URL from the SBOM, and add the ID grype reports to the aliases)"
  fi
done < "${TMP}/stale"

echo "VEX: ${SUPPRESSED} match(es) covered by VEX; ${STALE} stale or unapplied statement(s)." | tee -a "${GITHUB_STEP_SUMMARY}"
{
  echo "vex-suppressed-count=${SUPPRESSED}"
  echo "vex-stale-count=${STALE}"
} >> "${GITHUB_OUTPUT}"
