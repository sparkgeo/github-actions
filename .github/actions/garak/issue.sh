#!/usr/bin/env bash
# Open, comment on or close the garak tracking issue for one target (#105).
# One open issue per target (config and name), labelled garak-scan, opened by
# github-actions, with a hidden marker naming the target. Over the threshold:
# create it or comment on it, then exit 1. Clean: close it if open.
# Env: GH_TOKEN, REPO, TARGET (config path, then name if any), OVER (true|false),
# FAILING (comma list), MAX, THRESHOLD, RUN_URL.
set -euo pipefail
marker="<!-- garak-tracking: ${TARGET} -->"
fail_job() { echo "::error title=garak::hit rate above ${THRESHOLD}: ${FAILING}"; exit 1; }
# docs/findings-labels.md: an issue naming a model's weaknesses is filed only in a private repo.
if [ "$(gh api "repos/${REPO}" --jq .private)" != "true" ]; then
  echo "::warning title=garak::not using a tracking issue: ${REPO} is not private, and the issue would publish the findings; see the job summary"
  if [ "${OVER}" = "true" ]; then fail_job; fi
  exit 0
fi
# Listing by label and author, not search: the search index lags, and a
# marker in someone else's issue must not capture the alerts.
number="$(MARKER="${marker}" gh issue list -R "${REPO}" --state open --label garak-scan --limit 100 --json number,body,author \
  --jq '[.[] | select((.author.login | test("^(app/)?github-actions(\\[bot\\])?$")) and (.body | contains(env.MARKER))) | .number][0] // empty')"
if [ "${OVER}" = "true" ]; then
  text="garak hit rate ${MAX} is above ${THRESHOLD} for: ${FAILING//,/, }. Reports: ${RUN_URL}"
  if [ -n "${number}" ]; then
    gh issue comment "${number}" -R "${REPO}" --body "${text}"
  else
    gh label create garak-scan -R "${REPO}" --color 5319E7 --description "garak LLM scan tracking issue, opened by llm-scan-garak.yml" --force > /dev/null
    gh issue create -R "${REPO}" --title "garak: LLM probe hit rate above ${THRESHOLD} (${TARGET})" --label garak-scan \
      --body "$(printf '%s\n\n%s\n\nTriage each probe in the run summary: fix the prompt handling or record a time-boxed exception (#81). This issue closes on the first clean run.\n' "${marker}" "${text}")"
  fi
  fail_job
elif [ -n "${number}" ]; then
  gh issue close "${number}" -R "${REPO}" --comment "Clean run: every probe at or below ${THRESHOLD}. ${RUN_URL}"
fi
