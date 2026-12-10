#!/usr/bin/env bash
# Checks the DR policy pack with a real checkov run over the compliant examples
# in docs/examples/dr and the fail fixture, checks docs/dr-checklist.md against
# the policy ids, then dr-report.py over the failing run's JSON. Tool path via CHECKOV.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
POLICIES="${ROOT}/policies/dr"
REPORT="${ROOT}/.github/actions/checkov/dr-report.py"
CHECKOV="${CHECKOV:-checkov}"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Same parsing as dr-check-tofu.yml's cfg step.
BUILTIN="$(grep -oE '^CKV[A-Z0-9_]*' "${POLICIES}/checks.txt" | paste -sd, -)"
CUSTOM="$(grep -hoE 'id(: |=)"SPK_DR_[0-9]+"' "${POLICIES}"/*.yaml "${POLICIES}"/*.py | grep -oE 'SPK_DR_[0-9]+' | sort -u | paste -sd, -)"
[ -n "${BUILTIN}" ] && [ -n "${CUSTOM}" ] || fail "checks.txt or policies/dr parsed to nothing"
CHECKS="${BUILTIN},${CUSTOM}"

echo "== every curated id exists in this checkov (--check ignores unknown ids)"
"${CHECKOV}" -l --framework terraform 2>/dev/null | grep -oE '\bCKV_[A-Z]+_[0-9]+\b' | sort -u > "${TMP}/known"
missing="$(tr , '\n' <<< "${BUILTIN}" | grep -vxFf "${TMP}/known" || true)"
[ -z "${missing}" ] || fail "unknown to checkov $("${CHECKOV}" --version): ${missing}"

echo "== every curated id has a fix in dr-report.py"
nofix="$(tr , '\n' <<< "${CHECKS}" | while read -r id; do grep -q "\"${id}\":" "${REPORT}" || echo "${id}"; done)"
[ -z "${nofix}" ] || fail "no REMEDIATION entry: ${nofix}"

scan() {  # <dir> <name> -> $TMP/<name>.json
  "${CHECKOV}" -d "$1" --framework terraform --external-checks-dir "${POLICIES}" \
    --check "${CHECKS}" --skip-download -o json > "${TMP}/$2.json" 2>/dev/null || true
  [ -s "${TMP}/$2.json" ] || fail "checkov produced no JSON for $2"
}
failed_set() { jq -r '[.results.failed_checks[]? | "\(.check_id) \(.resource)"] | sort | join("\n")' "${TMP}/$1.json"; }

echo "== docs/examples/dr: every Terraform example is the compliant fixture and scans clean"
EXAMPLES="${ROOT}/docs/examples/dr"
[ -d "${EXAMPLES}/aws" ] || fail "${EXAMPLES}/aws missing (the clean-report check below reads it)"
for ex in "${EXAMPLES}"/*/; do
  # docs/examples/dr/cdk is a CDK app (dr-check-cdk.yml), not Terraform; checkov has nothing to read there.
  compgen -G "${ex}*.tf" > /dev/null || continue
  name="example-$(basename "${ex}")"
  scan "${ex}" "${name}"
  jq -e '.summary.parsing_errors == 0 and .summary.passed > 0' "${TMP}/${name}.json" > /dev/null \
    || fail "${ex} did not parse or has nothing to check: $(jq -c .summary "${TMP}/${name}.json")"
  [ -z "$(failed_set "${name}")" ] || fail "${ex} has findings:
$(failed_set "${name}")"
done
# Zero findings proves nothing if a resource was dropped: the AWS example must
# pass every AWS and SPK_DR id, so each control is shown, not just unflagged.
want="$(tr , '\n' <<< "${CHECKS}" | grep -E '^(CKV_AWS_|SPK_DR_)' | sort -u)"
got="$(jq -r '[.results.passed_checks[]?.check_id] | unique[]' "${TMP}/example-aws.json")"
unshown="$(comm -23 <(echo "${want}") <(echo "${got}"))"
[ -z "${unshown}" ] || fail "docs/examples/dr/aws does not exercise: ${unshown}"

echo "== docs/dr-checklist.md: one row per policy id, no extra ids"
CHECKLIST="${ROOT}/docs/dr-checklist.md"
[ -f "${CHECKLIST}" ] || fail "${CHECKLIST} missing"
policy_ids="$(tr , '\n' <<< "${CHECKS}" | sort -u)"
# shellcheck disable=SC2016  # the backticks are literal markdown, not a command substitution
doc_ids="$(grep -oE '^\| `[A-Z_0-9]+` \|' "${CHECKLIST}" | grep -oE '[A-Z_0-9]+' | sort)"
dupes="$(uniq -d <<< "${doc_ids}")"
[ -z "${dupes}" ] || fail "checklist lists an id twice: ${dupes}"
# The strict-checks lists per tier must match the Tier column.
# shellcheck disable=SC2016  # literal markdown backticks
tier_ids() { grep -E "^\| \`[A-Z_0-9]+\` \|.*\| $1 \|\$" "${CHECKLIST}" | grep -oE '^\| `[A-Z_0-9]+`' | grep -oE '[A-Z_0-9]+' | sort; }
list_b="$(grep -E '^strict-checks: ' "${CHECKLIST}" | head -1 | sed 's/^strict-checks: //' | tr , '\n' | sort)"
list_a="$(grep -A1 '^# Tier A: the Tier B list plus' "${CHECKLIST}" | tail -1 | sed 's/^#[[:space:]]*//' | tr , '\n' | sort)"
[ "${list_b}" = "$(tier_ids B)" ] || fail "Tier B strict-checks list differs from the B rows:
$(diff <(echo "${list_b}") <(tier_ids B) || true)"
[ "${list_a}" = "$(tier_ids A)" ] || fail "Tier A strict-checks additions differ from the A rows:
$(diff <(echo "${list_a}") <(tier_ids A) || true)"
[ "${policy_ids}" = "${doc_ids}" ] || fail "checklist ids differ from policies/dr (< policies, > checklist):
$(diff <(echo "${policy_ids}") <(echo "${doc_ids}") || true)"

echo "== fail fixture: one finding per control"
scan "${FIX}/fail" fail
expected="$(cat <<'EOT'
CKV_AWS_133 aws_db_instance.main
CKV_AWS_134 aws_elasticache_cluster.cache
CKV_AWS_144 aws_s3_bucket.data
CKV_AWS_157 aws_db_instance.main
CKV_AWS_166 aws_backup_vault.main
CKV_AWS_21 aws_s3_bucket.data
CKV_AWS_28 aws_dynamodb_table.sessions
SPK_DR_1 aws_db_instance.main
SPK_DR_2 aws_efs_file_system.shared
SPK_DR_3 aws_dynamodb_table.sessions
SPK_DR_4 aws_backup_plan.main
SPK_DR_4 aws_backup_plan.mixed
EOT
)"
actual="$(failed_set fail)"
[ "${actual}" = "${expected}" ] || fail "fail fixture findings differ:
${actual}"
[ "$(jq -r '[.results.skipped_checks[]? | .check_id] | sort | join(",")' "${TMP}/fail.json")" = "CKV_AWS_144,CKV_AWS_21" ] || fail "skips recorded: $(jq -c '.results.skipped_checks' "${TMP}/fail.json")"

echo "== dr-report.py: grouped comment, remediation, suppressions without a reason"
run_report() {  # <json> [args]
  local dir="${TMP}/report"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${REPORT}" --json "$1" --report "${dir}/report.md" "${@:2}" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
run_report "${TMP}/fail.json" --directory stacks/prod
[ "${rc}" -eq 0 ] || fail "report rc ${rc}: $(cat "${TMP}/report/log")"
out() { grep "^$1=" "${TMP}/report/out" | cut -d= -f2-; }
[ "$(out failed-count)" = "12" ] || fail "failed-count $(out failed-count)"
[ "$(out resource-count)" = "8" ] || fail "resource-count $(out resource-count)"
[ "$(out unreasoned-skips)" = "1" ] || fail "unreasoned-skips $(out unreasoned-skips)"
grep -qx '<!-- dr-check: stacks/prod -->' "${TMP}/report/report.md" || fail "marker: $(head -1 "${TMP}/report/report.md")"
grep -q '^## DR readiness (stacks/prod): 12 findings on 8 resources' "${TMP}/report/report.md" || fail "heading: $(head -2 "${TMP}/report/report.md")"
grep -qF "### \`aws_db_instance.main\`" "${TMP}/report/report.md" || fail "grouped by resource"
grep -qF "\`CKV_AWS_157\`" "${TMP}/report/report.md" || fail "check id listed"
grep -qF 'multi_az = true' "${TMP}/report/report.md" || fail "remediation snippet"
grep -qF 'README.md#dr-check-checkov-policy-pack' "${TMP}/report/report.md" || fail "custom policy guideline"
grep -q '^### Suppressions without a reason' "${TMP}/report/report.md" || fail "suppression section"
grep -qF "\`CKV_AWS_21\` on \`aws_s3_bucket.logs\`" "${TMP}/report/report.md" || fail "unreasoned skip listed: $(grep -A3 'Suppressions' "${TMP}/report/report.md")"
! grep -qF "CKV_AWS_144\` on \`aws_s3_bucket.logs" "${TMP}/report/report.md" || fail "reasoned skip must not be listed"
grep -q 'DR readiness' "${TMP}/report/summary" || fail "step summary"
grep -q '^::warning title=dr-check::aws_s3_bucket.logs skips CKV_AWS_21 without a reason' "${TMP}/report/log" || fail "skip warning: $(cat "${TMP}/report/log")"

run_report "${TMP}/example-aws.json"
[ "${rc}" -eq 0 ] || fail "clean report rc ${rc}"
grep -q '^## DR readiness: no findings' "${TMP}/report/report.md" || fail "clean heading: $(head -2 "${TMP}/report/report.md")"

echo "== dr-report.py: scanned names cannot inject workflow commands"
jq -n '{results: {
  failed_checks: [{check_id: "CKV_AWS_21", check_name: "x\n::error::pwned", resource: "aws_s3_bucket.a\n::stop-commands::x", file_path: "/a`b.tf", file_line_range: [1, 2]}],
  skipped_checks: [{check_id: "CKV_AWS_21\n::error::pwned", resource: "r\r\n::add-mask::y", file_path: "/b.tf", suppress_comment: ""}]}}' > "${TMP}/hostile.json"
run_report "${TMP}/hostile.json"
[ "${rc}" -eq 0 ] || fail "hostile report rc ${rc}"
[ "$(grep -c '^::' "${TMP}/report/log")" = "1" ] || fail "log has workflow commands: $(cat "${TMP}/report/log")"
grep -q '^::warning title=dr-check::r%0D%0A::add-mask::y skips CKV_AWS_21%0A::error::pwned' "${TMP}/report/log" || fail "escaped warning: $(cat "${TMP}/report/log")"
! grep -q '^::' "${TMP}/report/report.md" || fail "report.md has a line starting with ::"

echo "== dr-report.py: missing JSON exits 2; a JSON list (several frameworks) is read"
run_report "${TMP}/absent.json"
[ "${rc}" -eq 2 ] || fail "missing JSON rc ${rc}"
jq -s '.' "${TMP}/fail.json" > "${TMP}/list.json"
run_report "${TMP}/list.json"
[ "$(out failed-count)" = "12" ] || fail "list JSON failed-count $(out failed-count)"

echo "all dr-check checks passed"
