#!/usr/bin/env bash
# Open or update one issue per end-of-life product cycle (issue #230).
# Env: GH_TOKEN, REPO, REPORT (eol.py JSON), RUN_URL.
set -euo pipefail
# docs/findings-labels.md: a finding issue names an unfixed weakness, so it is filed only in a private repo.
if [ "$(gh api "repos/${REPO}" --jq .private)" != "true" ]; then
  echo "::warning title=eol-check::${REPO} is not private, so no issues are opened (docs/findings-labels.md); the findings are in the annotations and the job summary"
  exit 0
fi
gh label create end-of-life -R "${REPO}" --color B60205 --description "Runtime or framework past end of life (endoflife.date)" --force > /dev/null
# Colours and descriptions from docs/findings-labels.md; an existing label is left as it is.
gh label create security-finding -R "${REPO}" --color D93F0B --description "Security finding from a CI scan gate; pair with one sla:* label" > /dev/null 2>&1 || true
gh label create sla:high -R "${REPO}" --color E99695 --description "High: 7 days in production, 30 days in non-production" > /dev/null 2>&1 || true
gh label create sla:medium -R "${REPO}" --color FBCA04 --description "Medium: 30 days in production, 90 days in non-production" > /dev/null 2>&1 || true
# One issue per product cycle; a version string change within the cycle updates the same issue.
jq -c '[.[] | select(.status == "eol")] | group_by(.product + " " + .cycle)[] ' "${REPORT}" | while IFS= read -r group; do
  TITLE="$(jq -r '"End of life: \(.[0].product) \(.[0].cycle)"' <<< "${group}")"
  SEVERITY="$(jq -r '.[0].severity' <<< "${group}")"
  BODY="$(jq -r --arg run "${RUN_URL}" '
    "**\(.[0].product) \(.[0].cycle)** reached end of life " +
    (if .[0].eol == true or .[0].eol == null then "(endoflife.date gives no date)" else "on **\(.[0].eol)**" end) +
    " and no longer receives security fixes. " +
    "The latest cycle is \(.[0].latest_cycle) (https://endoflife.date/\(.[0].product)).\n\n" +
    "Severity: \(.[0].severity) (SecOps plan Step 25; production runtimes are High).\n\n" +
    "Found in:\n" + (map("- `\(.source)`: \(.version)") | join("\n")) +
    "\n\nLast checked: \($run)\n\nClose this issue once every source above is on a supported cycle; the next run opens a new one if not."' <<< "${group}")"
  # number and any sla:* label other than this run's severity (production can change between runs)
  existing="$(TITLE="${TITLE}" SEV="sla:${SEVERITY}" gh issue list -R "${REPO}" --state open --label end-of-life --limit 500 \
    --json number,title,labels --jq '[.[] | select(.title == env.TITLE)][0] // empty
      | "\(.number) \([.labels[].name | select(startswith("sla:") and . != env.SEV)] | join(","))"')"
  if [ -n "${existing}" ]; then
    read -r number stale <<< "${existing}"
    args=(--body "${BODY}" --add-label "sla:${SEVERITY}")
    [ -n "${stale:-}" ] && args+=(--remove-label "${stale}")
    gh issue edit "${number}" -R "${REPO}" "${args[@]}" > /dev/null
    echo "::notice title=eol-check::updated #${number} (${TITLE})"
  else
    gh issue create -R "${REPO}" --title "${TITLE}" --label "security-finding,sla:${SEVERITY},end-of-life" --body "${BODY}"
  fi
done
