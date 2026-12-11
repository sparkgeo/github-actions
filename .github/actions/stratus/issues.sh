#!/usr/bin/env bash
# Open or update one issue per missed technique (issue #178,
# docs/validation.md section 4). Env: GH_TOKEN, REPO, RESULTS, RUN_URL.
set -euo pipefail
# docs/findings-labels.md: a finding issue names an unfixed weakness, so it is
# filed only in a private repo. `.private` is also true for an internal one,
# which every member of the enterprise can read: check the visibility.
if [ "$(gh api "repos/${REPO}" --jq .visibility)" != "private" ]; then
  echo "::warning title=stratus::${REPO} is not private, so no issues are opened (docs/findings-labels.md)"
  exit 0
fi
# Colours and descriptions from docs/findings-labels.md; an existing label is left as it is.
gh label create security-finding -R "${REPO}" --color D93F0B --description "Security finding from a CI scan gate; pair with one sla:* label" > /dev/null 2>&1 || true
gh label create sla:high -R "${REPO}" --color E99695 --description "High: 7 days in production, 30 days in non-production" > /dev/null 2>&1 || true
gh label create validation:miss -R "${REPO}" --color 5D0F0F --description "A technique the controls neither prevented nor detected in a validation run" > /dev/null 2>&1 || true
jq -c '.[] | select(.outcome == "missed")' "${RESULTS}" | while IFS= read -r r; do
  TITLE="$(jq -r '"Validation miss: \(.technique)"' <<< "${r}")"
  BODY="$(jq -r --arg run "${RUN_URL}" '
    "Stratus Red Team detonated **`\(.technique)`** (\(.tactic)" + (if .attack != "" then ", ATT&CK \(.attack)" else "" end) +
    ") in \(.platform) `\(.account)` at \(.detonated_at). The alert check found no alert in the window.\n\n" +
    (if (.rules | length) > 0 then "Expected to fire: " + (.rules | map("detection rule `\(.rule)` (expects \(.expect))") | join(", ")) + ".\n\n" else "No detection rule names this technique in its test case.\n\n" end) +
    "Run: \($run)\n\nClose this issue when a run records the technique as detected or prevented (docs/validation.md section 6)."' <<< "${r}")"
  number="$(TITLE="${TITLE}" gh issue list -R "${REPO}" --state open --label validation:miss --limit 500 \
    --json number,title --jq '[.[] | select(.title == env.TITLE)][0].number // empty')"
  if [ -n "${number}" ]; then
    gh issue comment "${number}" -R "${REPO}" --body "Missed again. ${BODY}" > /dev/null
    echo "::notice title=stratus::commented on #${number} (${TITLE})"
  else
    gh issue create -R "${REPO}" --title "${TITLE}" --label "security-finding,sla:high,validation:miss" --body "${BODY}"
  fi
done
