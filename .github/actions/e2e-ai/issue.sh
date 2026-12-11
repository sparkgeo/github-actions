#!/usr/bin/env bash
# Open or update the tracking issue for cross-tenant reads found by the
# tenant-isolation project (issue #182). Run from a job that holds
# issues: write and no model key (security-agent rule 11).
#
# usage: issue.sh FINDINGS   (report.py's tenant-findings.json)
# Env: GH_TOKEN, REPO, TARGET, RUN_URL.
#
# One open issue per target host, titled "E2E tenant isolation: <host>".
# A read with an HTTP 2xx response that the model also saw as showing the
# object is confirmed: security-finding and sla:critical (a cross-tenant
# read is a Critical under Step 25). A read the model reported without a 2xx
# response is ai-informational (rule 6). Labels come from this fixed list.
# A confirmed issue is never downgraded: a later run without a confirmed
# read only comments, and a person closes the issue once it is fixed.
# The URLs are the ones the tests opened; they go into code spans.
set -euo pipefail
FINDINGS="$1"
# docs/findings-labels.md: a finding issue names an unfixed weakness, so it is filed only in a private repo.
if [ "$(gh api "repos/${REPO}" --jq .private)" != "true" ]; then
  echo "::warning title=e2e-ai::not opening a tracking issue: ${REPO} is not private; see the job summary"
  exit 0
fi
HOST="$(python3 -I -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).netloc)' "${TARGET}")"
TITLE="E2E tenant isolation: ${HOST}"
CONFIRMED="$(jq '[.[] | select(.confirmed)] | length' "${FINDINGS}")"
if [ "${CONFIRMED}" -gt 0 ]; then
  LABELS="e2e-tenant-isolation,security-finding,sla:critical"
else
  LABELS="e2e-tenant-isolation,ai-informational"
fi
BODY="$(jq -r --arg host "${HOST}" --arg run "${RUN_URL}" '
  def cell: tostring | gsub("[`|\r\n]"; " ") | "`" + .[:300] + "`";
  def table: if length == 0 then "None.\n"
    else "| Object | HTTP status |\n|---|---|\n" + (map("| \(.url | cell) | \(.status) |") | join("\n")) + "\n" end;
  "The tenant-isolation tests on **\($host)** (staging) signed in as test user 2 and opened objects test user 1 had just created.\n\n" +
  "### Confirmed cross-tenant reads\n\nHTTP 2xx, and the test found user 1'"'"'s data on the page. Fix under the Step 25 SLA (Critical).\n\n" +
  (map(select(.confirmed)) | table) +
  "\n### AI-informational\n\nThe model or the test saw the object without the evidence above: check by hand (docs/ai-security-agent-rule.md, rule 6).\n\n" +
  (map(select(.confirmed | not)) | table) +
  "\nScreenshots, the Playwright trace and what the model was sent are in the artefact of the run: \($run)\n\n" +
  "Label this issue `ai-review:true-positive` or `ai-review:false-positive` once a person has checked it (rule 9)."' "${FINDINGS}")"

gh label create e2e-tenant-isolation -R "${REPO}" --color 0E8A16 --description "Cross-tenant read found by e2e-ai-playwright.yml" --force > /dev/null
# Colours and descriptions from docs/findings-labels.md; an existing label is left as it is.
IFS=, read -r -a labels <<< "${LABELS}"
for l in "${labels[@]}"; do
  case "${l}" in
    security-finding) c=D93F0B d="Security finding from a CI scan gate; pair with one sla:* label" ;;
    sla:critical) c=B60205 d="Critical: 48 h production, 7 d non-production" ;;
    ai-informational) c=C5DEF5 d="Model-raised finding without reproducer or traced path; no SLA clock" ;;
    *) continue ;;
  esac
  gh label create "${l}" -R "${REPO}" --color "${c}" --description "${d}" > /dev/null 2>&1 || true
done

existing="$(TITLE="${TITLE}" gh issue list -R "${REPO}" --state open --label e2e-tenant-isolation --limit 100 --json number,title,labels \
  --jq '[.[] | select(.title == env.TITLE)][0] // empty')"
if [ -z "${existing}" ]; then
  gh issue create -R "${REPO}" --title "${TITLE}" --label "${LABELS}" --body "${BODY}"
else
  number="$(jq -r .number <<< "${existing}")"
  was_confirmed="$(jq '[.labels[]?.name] | index("security-finding") != null' <<< "${existing}")"
  if [ "${CONFIRMED}" -gt 0 ]; then
    # Now confirmed: ai-informational comes off (only if the issue has it, so the label exists).
    stale="$(jq -r '[.labels[]?.name] | map(select(. == "ai-informational")) | join(",")' <<< "${existing}")"
    gh issue edit "${number}" -R "${REPO}" --body "${BODY}" --add-label "${LABELS}" ${stale:+--remove-label "${stale}"} > /dev/null
    gh issue comment "${number}" -R "${REPO}" --body "Seen again in ${RUN_URL}." > /dev/null
  elif [ "${was_confirmed}" = true ]; then
    # The body keeps the confirmed evidence; this run's reads are in its artefact.
    gh issue comment "${number}" -R "${REPO}" --body "No confirmed read in ${RUN_URL}; ai-informational reads are in its summary. The confirmed reads above stand until a person closes this issue." > /dev/null
  else
    gh issue edit "${number}" -R "${REPO}" --body "${BODY}" --add-label "${LABELS}" > /dev/null
    gh issue comment "${number}" -R "${REPO}" --body "Seen again in ${RUN_URL}." > /dev/null
  fi
  echo "Updated #${number}."
fi
