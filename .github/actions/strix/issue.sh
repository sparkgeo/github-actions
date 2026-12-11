#!/usr/bin/env bash
# Open or update the tracking issue for a Strix target (issue #188). Run from
# a job that holds issues: write and no model key (security-agent rule 11).
# One open issue per target host (and non-default port), titled
# "DAST Strix: <host>". Its body lists the confirmed findings (Step 25 SLA)
# and the ai-informational ones (no SLA clock), and keeps their keys in a
# hidden marker; a run that files keys the marker lacks comments, so watchers
# are notified. Labels come from a fixed list: security-finding and the
# sla:* label of the worst confirmed finding, or ai-informational when
# nothing is confirmed. Finding text is the model's: it goes into code spans.
# Env: GH_TOKEN, REPO, TARGET, FINDINGS (report.py findings.json), RUN_URL, ARTIFACT.
set -euo pipefail
# docs/findings-labels.md: a finding issue names an unfixed weakness, so it is filed only in a private repo.
if [ "$(gh api "repos/${REPO}" --jq .private)" != "true" ]; then
  echo "::warning title=strix::not opening a tracking issue: ${REPO} is not private, and the issue would publish the findings; see the job summary"
  exit 0
fi
HOST="$(python3 -I -c '
import sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
port = u.port if u.port not in (None, {"http": 80, "https": 443}.get(u.scheme)) else None
print((u.hostname or "") + (f":{port}" if port else ""))' "${TARGET}")"
TITLE="DAST Strix: ${HOST}"
COUNT="$(jq length "${FINDINGS}")"

existing="$(TITLE="${TITLE}" gh issue list -R "${REPO}" --state open --label dast-strix --limit 100 --json number,title,body,labels \
  --jq '[.[] | select(.title == env.TITLE)][0] // empty')"
if [ -z "${existing}" ] && [ "${COUNT}" = "0" ]; then
  echo "No Strix findings and no open tracking issue for ${HOST}."
  exit 0
fi

# Unknown severities rank as critical, as in report.py.
SLA="$(jq -r '[.[] | select(.confirmed) | .severity] as $s
  | if $s == [] then "" else
      ({"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}) as $r
      | ($s | map($r[.] // 4) | max) as $m
      | if $m <= 1 then "sla:low" elif $m == 2 then "sla:medium" elif $m == 3 then "sla:high" else "sla:critical" end end' "${FINDINGS}")"
if [ -n "${SLA}" ]; then LABELS="dast-strix,security-finding,${SLA}"; else LABELS="dast-strix,ai-informational"; fi

KEYS="$(jq -r '[.[].key] | unique | join(",")' "${FINDINGS}")"
BODY="$(jq -r --arg host "${HOST}" --arg run "${RUN_URL}" --arg keys "${KEYS}" --arg artifact "${ARTIFACT}" '
  def cell: tostring | gsub("[`|\r\n]"; " ") | if . == "" then "" else "`" + .[:200] + "`" end;
  def table: if length == 0 then "None.\n"
    else "| Severity | Finding | Where | Report |\n|---|---|---|---|\n" +
      (map("| \(.severity) | \(.title | cell) | \("\(.method) \(.endpoint)" | ltrimstr(" ") | cell) | \(.id | cell) |") | join("\n")) + "\n" end;
  "Strix, an autonomous pentest agent, tested **\($host)** (staging). A model found and wrote up these findings.\n\n" +
  "### Confirmed\n\nHigh confidence, a proof of concept, and HTTP traffic Strix recorded. Triage each under the Step 25 SLA.\n\n" +
  (map(select(.confirmed)) | table) +
  "\n### AI-informational\n\nNo confirmed proof: no SLA clock (docs/ai-security-agent-rule.md, rule 6).\n\n" +
  (map(select(.confirmed | not)) | table) +
  "\nEach finding'"'"'s write-up and proof of concept is its `vulnerabilities/<report>.md` in the `\($artifact)` artefact of the latest run: \($run)\n\n" +
  "Label a confirmed finding `ai-review:true-positive` or `ai-review:false-positive` once a person has checked it (rule 9). Close this issue when none remain.\n\n" +
  "<!-- strix-keys: \($keys) -->"' "${FINDINGS}")"

gh label create dast-strix -R "${REPO}" --color 0E8A16 --description "Strix tracking issue, opened by dast-strix.yml or dast-scheduled.yml" --force > /dev/null
# Colours and descriptions from docs/findings-labels.md; an existing label is left as it is.
IFS=, read -r -a labels <<< "${LABELS}"
for l in "${labels[@]}"; do
  case "${l}" in
    security-finding) c=D93F0B d="Security finding from a CI scan gate; pair with one sla:* label" ;;
    sla:critical) c=B60205 d="Critical: 48 h production, 7 d non-production" ;;
    sla:high) c=E99695 d="High: 7 d production, 30 d non-production" ;;
    sla:medium) c=FBCA04 d="Medium: 30 d production, 90 d non-production" ;;
    sla:low) c=C2E0C6 d="Low: 90 d or next maintenance; tracked only in non-production" ;;
    ai-informational) c=C5DEF5 d="Model-raised finding without reproducer or traced path; no SLA clock" ;;
    *) continue ;;
  esac
  gh label create "${l}" -R "${REPO}" --color "${c}" --description "${d}" > /dev/null 2>&1 || true
done

if [ -z "${existing}" ]; then
  gh issue create -R "${REPO}" --title "${TITLE}" --label "${LABELS}" --body "${BODY}"
  exit 0
fi

number="$(jq -r '.number' <<< "${existing}")"
old="$(jq -r '.body' <<< "${existing}" | sed -n 's/.*<!-- strix-keys: \(.*\) -->.*/\1/p' | tr ',' '\n')"
new="$(jq -r '.[].key' "${FINDINGS}" | sort -u | grep -vxF -f <(printf '%s\n' "${old}") || true)"
# The finding labels this script manages that no longer apply come off, so the SLA label follows the worst open finding.
stale="$(jq -r --arg keep "${LABELS}" '[.labels[]?.name] - ($keep | split(","))
  | map(select(. == "security-finding" or . == "ai-informational" or startswith("sla:"))) | join(",")' <<< "${existing}")"
gh issue edit "${number}" -R "${REPO}" --body "${BODY}" --add-label "${LABELS}" ${stale:+--remove-label "${stale}"} > /dev/null
if [ -n "${new}" ]; then
  gh issue comment "${number}" -R "${REPO}" --body "New Strix findings in ${RUN_URL}:
$(printf '%s\n' "${new}" | sed 's/^/- /')"
fi
echo "Updated #${number} (${COUNT} findings; new: $(printf '%s' "${new}" | grep -c . || true))."
