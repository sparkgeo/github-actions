#!/usr/bin/env bash
# CodeQL gate. Inputs via env: SARIF_DIR (directory of *.sarif written by
# github/codeql-action/analyze, one per language), FAIL_ON
# (critical|high|medium|moderate|low|none). Writes per-severity counts and
# max-severity to GITHUB_OUTPUT, a table to GITHUB_STEP_SUMMARY, and one
# inline annotation per result.
#
# Severity comes from the rule's `security-severity` property (a CVSS-like
# score CodeQL attaches to security queries) mapped per docs/gate-policy.md:
# critical >= 9.0, high >= 7.0, medium >= 4.0, low >= 0.1. Results whose rule
# has no score, or a score below 0.1 (code-quality queries), are reported as
# `info` and never block.
#
# CodeQL keeps its rules in the query packs (run.tool.extensions[].rules) and
# points each result at one with rule.toolComponent.index + rule.index;
# run.tool.driver.rules is empty. Older or hand-written SARIF keeps them in
# driver.rules with ruleIndex. Both are resolved, then a lookup by rule id.
#
# Fails closed: no SARIF, a file that is not SARIF, or a score that is not a
# number fails the gate (no SARIF passes only at `none`).
set -euo pipefail

case "${FAIL_ON}" in
  critical)        THRESH=4 ;;
  high)            THRESH=3 ;;
  medium|moderate) THRESH=2 ;;
  low)             THRESH=1 ;;
  none)            THRESH=0 ;;
  *) echo "::error title=codeql::invalid fail-on-severity '${FAIL_ON}' (critical|high|medium|low|none)"; exit 1 ;;
esac

write_outputs() {
  {
    echo "critical-count=${CRIT}"
    echo "high-count=${HIGH}"
    echo "medium-count=${MED}"
    echo "low-count=${LOW}"
    echo "info-count=${INFO}"
    echo "max-severity=${MAX}"
  } >> "${GITHUB_OUTPUT:-/dev/null}"
}
CRIT=0; HIGH=0; MED=0; LOW=0; INFO=0; MAX=none; MAXSCORE=0

shopt -s nullglob
files=("${SARIF_DIR}"/*.sarif)
if [ "${#files[@]}" -eq 0 ]; then
  write_outputs
  if [ "${THRESH}" -eq 0 ]; then
    echo "::warning title=codeql::no SARIF files found under ${SARIF_DIR}; nothing was gated"
    exit 0
  fi
  echo "::error title=codeql::no SARIF files found under ${SARIF_DIR}: the analysis did not run or wrote nothing, so the gate cannot pass"
  exit 1
fi
for f in "${files[@]}"; do
  if ! jq -e '(.runs | type) == "array"' "$f" > /dev/null 2>&1; then
    write_outputs
    echo "::error title=codeql::$(basename "$f") is not SARIF (no runs array); failing closed"
    exit 1
  fi
done

# Workflow-command escaping: esc for messages, prop for properties (file,
# title), which also need ':' and ','. Tabs become spaces so the tab-separated
# row below keeps its fields.
# shellcheck disable=SC2016  # jq program, not shell
JQ_DEFS='
  def esc: tostring | gsub("\t"; " ") | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
  def prop: esc | gsub(":"; "%3A") | gsub(","; "%2C");
'
# One row per result: score \t file \t line \t ruleId \t message \t language.
# Score "-" when the rule has no security-severity: a leading empty tab field
# would be dropped by `read`.
ROWS="$(jq -r "${JQ_DEFS}"'
  .runs[] as $run
  | ((($run.automationDetails.id // "") | try (capture("language:(?<l>[^/]+)") | .l) catch null) // "unknown") as $lang
  | ($run.tool.driver.rules // []) as $drv
  | [($run.tool.extensions // [])[] | (.rules // [])] as $ext
  | (([$drv[], $ext[][]] | map(select(.id != null) | {key: .id, value: .}) | from_entries)) as $byid
  | ($run.results // [])[]
  | (.ruleId // .rule.id // "") as $rid
  | (if .rule.toolComponent.index != null and .rule.index != null then $ext[.rule.toolComponent.index][.rule.index]
     elif (.ruleIndex // .rule.index) != null then $drv[(.ruleIndex // .rule.index)]
     else null end) as $r1
  | ($r1 // $byid[$rid]) as $rule
  | (($rule.properties["security-severity"] // "-") | tostring) as $score
  | (.locations[0].physicalLocation.artifactLocation.uri // "") as $file
  | (.locations[0].physicalLocation.region.startLine // 0) as $line
  | [$score, ($file | prop), ($line | tostring), (if $rid == "" then "unknown-rule" else $rid end | prop), ((.message.text // "") | esc), ($lang | prop)]
  | join("\t")
' "${files[@]}")"

ge() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a + 0 >= b + 0)}'; }

BAD=0
while IFS=$'\t' read -r score file line rid message lang; do
  [ -n "${score:-}" ] || continue
  if [ "${score}" = "-" ]; then
    sev=info; INFO=$((INFO+1)); kind=notice
  elif [[ ! "${score}" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "::error title=codeql::rule ${rid} has a security-severity that is not a number; failing closed"
    BAD=1; continue
  elif ge "${score}" 9.0; then sev=critical; CRIT=$((CRIT+1)); kind=error
  elif ge "${score}" 7.0; then sev=high;     HIGH=$((HIGH+1)); kind=error
  elif ge "${score}" 4.0; then sev=medium;   MED=$((MED+1));   kind=warning
  elif ge "${score}" 0.1; then sev=low;      LOW=$((LOW+1));   kind=notice
  else sev=info; INFO=$((INFO+1)); kind=notice; fi
  if [ "${sev}" != info ] && ! ge "${MAXSCORE}" "${score}"; then MAXSCORE="${score}"; fi
  if [ -n "${file}" ]; then
    echo "::${kind} file=${file},line=${line},title=codeql ${sev} ${rid}::${message:0:300} [${lang}]"
  else
    echo "::${kind} title=codeql ${sev} ${rid}::${message:0:300} [${lang}]"
  fi
done <<< "${ROWS}"

RANK=0
if   [ "${CRIT}" -gt 0 ]; then MAX=critical; RANK=4
elif [ "${HIGH}" -gt 0 ]; then MAX=high;     RANK=3
elif [ "${MED}"  -gt 0 ]; then MAX=medium;   RANK=2
elif [ "${LOW}"  -gt 0 ]; then MAX=low;      RANK=1
fi

{
  echo "## CodeQL"
  echo
  echo "| Severity | Count |"
  echo "|---|---|"
  echo "| critical (≥ 9.0) | ${CRIT} |"
  echo "| high (≥ 7.0) | ${HIGH} |"
  echo "| medium (≥ 4.0) | ${MED} |"
  echo "| low (≥ 0.1) | ${LOW} |"
  echo "| quality (no security score) | ${INFO} |"
  echo
  echo "SARIF files: ${#files[@]}. Gate: \`fail-on-severity: ${FAIL_ON}\`; highest security score: \`${MAXSCORE}\` (\`${MAX}\`). GitHub shows at most 10 annotations of each kind per step; the Security tab has the full list."
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

write_outputs
echo "codeql: critical ${CRIT}, high ${HIGH}, medium ${MED}, low ${LOW}, quality ${INFO}; threshold '${FAIL_ON}'"

if [ "${BAD}" -ne 0 ]; then
  echo "::error title=codeql::one or more results had a security-severity that is not a number; the gate cannot rank them."
  exit 1
fi
if [ "${THRESH}" -gt 0 ] && [ "${RANK}" -ge "${THRESH}" ]; then
  echo "::error title=codeql::security findings at or above '${FAIL_ON}' severity (max score ${MAXSCORE})."
  exit 1
fi
