#!/usr/bin/env bash
# Checks the privacy review gate's gate.py against fixture PRs, reviews, team
# members, changed-file lists, a ropa.yml and privado reports: the three
# triggers, the three requirements, stale and revoked approvals, non-member
# approvals, the reviewer fallback and the untriggered case. Standard
# library only; needs jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
GATE="${ROOT}/.github/actions/privacy-review-gate/gate.py"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <pr> <reviews> <changed> [args]; sets rc; runs inside fixtures so IaC files resolve
  : > "${TMP}/$1.out"
  set +e
  (cd "${FIX}" && GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${GATE}" --pr "$2" --reviews "$3" --changed "$4" --ropa ropa.yml --owner sparkgeo/privacy \
    --comment "${TMP}/$1.md" --output "${TMP}/$1.json" "${@:5}") > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
j() { jq -r "$2" "${TMP}/$1.json"; }

echo "== not triggered: plain change, empty PIA section"
run plain pr-plain.json reviews-approved.json changed-plain.txt --members members.json
[ "${rc}" -eq 0 ] || fail "plain rc ${rc}: $(cat "${TMP}/plain.log")"
[ "$(j plain .triggered)" = "false" ] || fail "plain must not trigger: $(jq -c .triggers "${TMP}/plain.json")"
grep -q '^## Privacy review gate: not required' "${TMP}/plain.summary" || fail "not-required heading"
[ "$(grep '^triggered=' "${TMP}/plain.out" | cut -d= -f2)" = "false" ] || fail "triggered output"

echo "== triggered by a models path, complete: label, approval on head by a team member, PIA link"
run ok pr-complete.json reviews-approved.json changed-models.txt --members members.json
[ "${rc}" -eq 0 ] || fail "ok rc ${rc}: $(cat "${TMP}/ok.log")"
{ [ "$(j ok .triggered)" = "true" ] && [ "$(j ok '.approvals | join(",")')" = "privacy-lead" ]; } || fail "ok approvals: $(jq -c . "${TMP}/ok.json")"
[ "$(j ok .link)" = "docs/pia/user-locations.md" ] || fail "pia link"
grep -q 'src/models/user.py.*matches \*\*/models/\*\*' "${TMP}/ok.summary" || fail "path reason"
grep -q 'section is filled in' "${TMP}/ok.summary" || fail "self-declared trigger"
[ "$(head -n 1 "${TMP}/ok.md")" = "<!-- privacy-review-gate -->" ] || fail "comment marker"
grep -q '^complete=true$' "${TMP}/ok.out" || fail "complete output"

echo "== a PIA link only inside the template's HTML comment does not count"
jq '.body = "## Privacy impact\n\n<!-- Link the PIA: docs/pia/<activity>.md -->\nAdds a location column to users, kept 90 days.\n"' "${FIX}/pr-complete.json" > "${TMP}/pr-comment-link.json"
run clink "${TMP}/pr-comment-link.json" reviews-approved.json changed-models.txt --members members.json
{ [ "${rc}" -eq 1 ] && [ "$(j clink .link)" = "null" ]; } || fail "link inside a comment counted: $(j clink .link)"

echo "== only a real link counts: prose, a path the PR does not hold, traversal and other schemes do not"
for body in 'PIA: docs/pia/user-locations.md' 'PIA: [pia](docs/pia/not-in-this-pr.md)' 'PIA: [pia](docs/pia/../../README.md)' \
    'PIA: [pia](javascript:docs/pia/user-locations.md)' 'PIA: [pia](docs/pia/user-locations.txt)' 'See docs/pia/ later'; do
  jq --arg b "## Privacy impact\n\nAdds a location column to users, kept 90 days.\n\n${body}\n" '.body = $b' "${FIX}/pr-complete.json" > "${TMP}/pr-nolink.json"
  run nolink "${TMP}/pr-nolink.json" reviews-approved.json changed-models.txt --members members.json
  { [ "${rc}" -eq 1 ] && [ "$(j nolink .link)" = "null" ]; } || fail "not a PIA link, counted: ${body} -> $(j nolink .link)"
done
jq '.body += "\nPIA: <https://github.com/sparkgeo/app/blob/main/docs/pia/user-locations.md>\n" | .body |= sub("\\[user locations\\]\\(docs/pia/user-locations.md\\)"; "")' "${FIX}/pr-complete.json" > "${TMP}/pr-url.json"
run url "${TMP}/pr-url.json" reviews-approved.json changed-models.txt --members members.json
[ "$(j url .link)" = "https://github.com/sparkgeo/app/blob/main/docs/pia/user-locations.md" ] || fail "URL to the PIA: $(j url .link)"

echo "== triggered, missing everything: no label, approval from a non-member only, no link"
jq '.labels = [] | .body = "## Summary\n\nAdd phone to the users table.\n"' "${FIX}/pr-complete.json" > "${TMP}/pr-missing.json"
jq '[.[] | select(.user.login == "random-dev")]' "${FIX}/reviews-approved.json" > "${TMP}/reviews-nonmember.json"
run miss "${TMP}/pr-missing.json" "${TMP}/reviews-nonmember.json" changed-models.txt --members members.json
[ "${rc}" -eq 1 ] || fail "missing must fail"
{ grep -q "^complete=false$" "${TMP}/miss.out" && grep -q "^missing-count=3$" "${TMP}/miss.out"; } || fail "complete/missing-count outputs"
[ "$(j miss '.missing | length')" = "3" ] || fail "three missing: $(jq -c .missing "${TMP}/miss.json")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^::error title=privacy-review::privacy review incomplete: label `privacy-review`; an approving review on the current head from a member of `sparkgeo/privacy`; a PIA link in the PR body matching `docs/pia/`' "${TMP}/miss.log" || fail "error line: $(grep '::error' "${TMP}/miss.log")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q 'Fill in the PIA template (https://github.com/sparkgeo/github-actions/blob/main/docs/pia-template.md)' "${TMP}/miss.summary" || fail "template pointer"

echo "== stale approval (earlier commit) and revoked approval (changes requested later) do not count"
run stale pr-complete.json reviews-stale.json changed-models.txt --members members.json
{ [ "${rc}" -eq 1 ] && grep -q 'approval by privacy-lead is for an earlier commit' "${TMP}/stale.log"; } || fail "stale approval"
run revoked pr-complete.json reviews-revoked.json changed-models.txt --members members.json
{ [ "${rc}" -eq 1 ] && [ "$(j revoked '.approvals | length')" = "0" ]; } || fail "revoked approval"
jq '. + [{"user":{"login":"privacy-lead"},"state":"DISMISSED","commit_id":"abc123","submitted_at":"2030-01-01T00:00:00Z"}]' "${FIX}/reviews-approved.json" > "${TMP}/reviews-dismissed.json"
run dismissed pr-complete.json "${TMP}/reviews-dismissed.json" changed-models.txt --members members.json
{ [ "${rc}" -eq 1 ] && [ "$(j dismissed '.approvals | length')" = "0" ]; } || fail "dismissed approval counted"
jq '. + [{"user":{"login":"privacy-lead"},"state":"COMMENTED","commit_id":"abc123","submitted_at":"2030-01-01T00:00:00Z"}]' "${FIX}/reviews-approved.json" > "${TMP}/reviews-commented.json"
run commented pr-complete.json "${TMP}/reviews-commented.json" changed-models.txt --members members.json
[ "${rc}" -eq 0 ] || fail "a later comment-only review must not revoke the approval"
run newhead pr-complete.json reviews-approved.json changed-models.txt --members members.json --head-sha def456
{ [ "${rc}" -eq 1 ] && grep -q 'is for an earlier commit' "${TMP}/newhead.log"; } || fail "--head-sha must override the PR's head"
jq 'del(.head)' "${FIX}/pr-complete.json" > "${TMP}/pr-nohead.json"
run nohead "${TMP}/pr-nohead.json" reviews-approved.json changed-models.txt --members members.json
[ "${rc}" -eq 1 ] || fail "no head SHA must fail closed"

echo "== reviewer fallback when the team cannot be read; no list at all is an explicit gap"
run fallback pr-complete.json reviews-approved.json changed-models.txt --reviewers Privacy-Lead,dpo
[ "${rc}" -eq 0 ] || fail "fallback rc ${rc}"
run nolist pr-complete.json reviews-approved.json changed-models.txt
{ [ "${rc}" -eq 1 ] && grep -q 'the token cannot read the team' "${TMP}/nolist.log"; } || fail "no reviewer list"

echo "== triggered by an IaC file that defines a ropa.yml store; by a privado new flow; not by an unchanged report"
run iac pr-plain.json reviews-approved.json changed-iac.txt --members members.json
{ [ "$(j iac .triggered)" = "true" ] && grep -q 'defines store aws_rds_cluster.app from ropa.yml' "${TMP}/iac.summary"; } || fail "iac trigger: $(jq -c .hits "${TMP}/iac.json")"
printf 'infra/bucket.tf\ninfra/events.tf\ninfra/unrelated.tf\n' > "${TMP}/changed-stores.txt"
run stores pr-plain.json reviews-approved.json "${TMP}/changed-stores.txt" --members members.json
[ "$(j stores '.hits | keys | join(",")')" = "infra/bucket.tf,infra/events.tf" ] || fail "store matches (block list, stack:id, no substring hits): $(jq -c .hits "${TMP}/stores.json")"
run privado pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privado privado-new.json
{ [ "$(j privado .triggered)" = "true" ] && [ "$(j privado '.privado_new | length')" = "3" ]; } || fail "privado trigger: $(jq -c .privado_new "${TMP}/privado.json")"
[ "${rc}" -eq 1 ] || fail "privado-triggered PR without label/link must fail"
run same pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privado privado-same.json
[ "$(j same .triggered)" = "false" ] || fail "unchanged report must not trigger"

echo "== privacy-reviewers does not widen a team that could be read"
jq 'map(if .user.login == "privacy-lead" then .user.login = "ex-member" else . end)' "${FIX}/reviews-approved.json" > "${TMP}/reviews-outsider.json"
run outsider pr-complete.json "${TMP}/reviews-outsider.json" changed-models.txt --members members.json --reviewers ex-member
{ [ "${rc}" -eq 1 ] && [ "$(j outsider '.approvals | length')" = "0" ]; } || fail "fallback list widened the team: $(j outsider .approvals)"

echo "== ropa.yml: multi-line flow list, block list before the next activity, unreadable file warns"
mkdir -p "${TMP}/ropa"
printf 'activities:\n  - id: a\n    stores: [\n      aws_rds_cluster.app,\n      "stacks/prod:aws_s3_bucket.logs"\n    ]\n  - id: b\n    stores:\n      - aws_s3_bucket.ingest  # raw uploads\n\n      # second bucket\n      - aws_s3_bucket.raw\n  - id: c\n    stores: []\n' > "${TMP}/ropa/ropa.yml"
python3 -I - "${GATE}" "${TMP}/ropa/ropa.yml" <<'PY' || fail "ropa parser"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gate", sys.argv[1]); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
got = g.ropa_stores(sys.argv[2])
want = {"aws_rds_cluster.app", "stacks/prod:aws_s3_bucket.logs", "aws_s3_bucket.ingest", "aws_s3_bucket.raw"}
assert got == want, got
rx = g.store_patterns({"module.db.aws_rds_cluster.main[0]"})["module.db.aws_rds_cluster.main[0]"]
assert rx.search('resource "aws_rds_cluster" "main" {'), "module address must match its resource block"
assert not g.filled("No changes to personal data handling."), "negative prose must not self-declare"
assert g.filled("Adds a location column to users, kept 90 days.")
PY
printf 'activities:\n  - id: a\n    stores: &s\n' > "${TMP}/ropa/odd.yml"
run oddropa pr-plain.json reviews-approved.json changed-plain.txt --members members.json --ropa "${TMP}/ropa/odd.yml"
grep -q 'exists but no stores were read' "${TMP}/oddropa.log" || fail "no-stores warning"

echo "== privado: an existing element newly sent to an existing third party triggers"
jq '.new = {"sources": [], "destinations": [], "sinks": {}, "third_party_flows": [["Data.Personal.Email", "Sinks.ThirdParties.API.sendgrid.net"]]}' "${FIX}/privado-new.json" > "${TMP}/privado-flow.json"
run pflow pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privado "${TMP}/privado-flow.json"
[ "$(j pflow '.privado_new | join(",")')" = "data element Data.Personal.Email newly sent to Sinks.ThirdParties.API.sendgrid.net" ] || fail "third_party_flows: $(j pflow .privado_new)"

echo "== default globs: each path matches, near misses do not"
printf 'ropa.yml\nretention.yml\ndb/migrations/001.sql\nmodels/x.py\napi/schema/a.json\nsrc/schemas/b.json\nreport.sql\nsrc/models_old/x.py\ndocs/schemas.md\n' > "${TMP}/changed-globs.txt"
run globs pr-plain.json reviews-approved.json "${TMP}/changed-globs.txt" --members members.json
[ "$(j globs '.hits | keys | join(",")')" = "api/schema/a.json,db/migrations/001.sql,models/x.py,report.sql,retention.yml,ropa.yml,src/schemas/b.json" ] || fail "globs: $(jq -c '.hits | keys' "${TMP}/globs.json")"

echo "== bad configuration fails with a clear message"
run badre pr-plain.json reviews-approved.json changed-plain.txt --pia-link-pattern 'docs/pia/('
{ [ "${rc}" -eq 2 ] && grep -q 'pia-link-pattern is not a valid regex' "${TMP}/badre.log"; } || fail "invalid pattern: $(cat "${TMP}/badre.log")"
run badhead pr-plain.json reviews-approved.json changed-plain.txt --pia-heading 'Privacy impact'
{ [ "${rc}" -eq 2 ] && grep -q "pia-heading must be a markdown heading" "${TMP}/badhead.log"; } || fail "heading without #"

echo "== privado signal asked for but missing, or without a baseline, triggers review (fail closed)"
run noprivado pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privado-unavailable
{ [ "${rc}" -eq 1 ] && [ "$(j noprivado .triggered)" = "true" ] && grep -q 'no privado report exists for this head yet' "${TMP}/noprivado.summary"; } || fail "privado-unavailable must trigger: $(cat "${TMP}/noprivado.log")"
jq '.baseline = false' "${FIX}/privado-same.json" > "${TMP}/privado-nobase.json"
run nobase pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privado "${TMP}/privado-nobase.json"
{ [ "${rc}" -eq 1 ] && grep -q 'has no baseline, so new data flows could not be diffed' "${TMP}/nobase.summary"; } || fail "report without baseline must trigger: $(cat "${TMP}/nobase.log")"
run nobaseok pr-complete.json reviews-approved.json changed-models.txt --members members.json --privado "${TMP}/privado-nobase.json"
[ "${rc}" -eq 0 ] || fail "a complete review satisfies the no-baseline trigger: $(cat "${TMP}/nobaseok.log")"

echo "== custom paths and pattern"
run cpaths pr-plain.json reviews-approved.json changed-plain.txt --members members.json --privacy-paths 'docs/**'
[ "$(j cpaths '.hits | keys | join(",")')" = "docs/guide.md" ] || fail "custom privacy-paths: $(jq -c .hits "${TMP}/cpaths.json")"
jq '.body += "\nPIA: https://tracker.example/pia/12\n"' "${FIX}/pr-complete.json" > "${TMP}/pr-tracker.json"
run ctrack "${TMP}/pr-tracker.json" reviews-approved.json changed-plain.txt --members members.json --pia-link-pattern 'https://tracker.example/pia/'
[ "$(j ctrack .link)" = "https://tracker.example/pia/12" ] || fail "custom pattern match: $(j ctrack .link)"
run custom pr-complete.json reviews-approved.json changed-plain.txt --members members.json --privacy-paths 'docs/**' --pia-link-pattern 'https://tracker.example/pia/'
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
{ [ "${rc}" -eq 1 ] && grep -q 'a PIA link in the PR body matching `https://tracker.example/pia/`' "${TMP}/custom.log"; } || fail "custom pattern"

echo "all privacy-review-gate checks passed"
