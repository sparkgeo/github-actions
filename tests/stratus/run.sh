#!/usr/bin/env bash
# Tests for .github/actions/stratus/stratus.py (issue #178): plan, the account
# guard, detonate with a fake stratus binary, and check with fake alert checks.
# No cloud access.
set -euo pipefail
cd "$(dirname "$0")/../.."
S=.github/actions/stratus/stratus.py
T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

# --- plan: techniques file + test cases, deduplicated, checked against `stratus list`
mkdir -p "${T}/tests"
printf 'technique: T1098.003\nsource: stratus:aws.persistence.iam-create-admin-user\nexpect: detected\n' > "${T}/tests/rule-a.yml"
printf 'technique: T1059\nsource: manual\nexpect: detected\n' > "${T}/tests/rule-b.yml"
printf 'technique: T1562.008\nsource: "stratus:aws.defense-evasion.cloudtrail-stop"\nexpect: prevented\n' > "${T}/tests/rule-c.yaml"
printf 'technique: T1562.008\nsource: stratus:aws.defense-evasion.cloudtrail-stop\nexpect: detected\n' > "${T}/tests/rule-d.yml"
printf '# comment\naws.persistence.iam-create-admin-user  # dup\n\naws.discovery.ec2-download-user-data\n' > "${T}/techniques.txt"
printf '| aws.persistence.iam-create-admin-user | x |\n| aws.discovery.ec2-download-user-data | x |\n| aws.defense-evasion.cloudtrail-stop | x |\n' > "${T}/known.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/techniques.txt" --tests-dir "${T}/tests" --known "${T}/known.txt" --out "${T}/plan.json"
got="$(jq -r '[.[] | "\(.technique)=" + ([.rules[] | "\(.rule):\(.expect)"] | join(","))] | join(" ")' "${T}/plan.json")"
[ "${got}" = "aws.persistence.iam-create-admin-user=rule-a:detected aws.discovery.ec2-download-user-data= aws.defense-evasion.cloudtrail-stop=rule-c:prevented,rule-d:detected" ] || fail "plan: ${got}"

printf 'aws.discovery.not-a-real-one\n' > "${T}/bad.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/bad.txt" --known "${T}/known.txt" --out "${T}/x.json" > "${T}/out" && fail "plan accepted an unknown technique"
grep -q "not in .stratus list." "${T}/out" || fail "plan: unknown technique message"
printf 'gcp.discovery.enumerate-permissions\n' > "${T}/bad.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/bad.txt" --out "${T}/x.json" > "${T}/out" && fail "plan accepted another platform's technique"
grep -q "is not a aws Stratus technique id" "${T}/out" || fail "plan: platform message"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/missing.txt" --tests-dir "${T}/none" --out "${T}/x.json" 2> /dev/null && fail "plan accepted an empty technique list"

# --- guard
python3 -I "${S}" guard --account 111111111111 --allowed "222222222222, 111111111111" > /dev/null || fail "guard refused an allowed account"
# A refusal is exit 1 with its message; any other failure (a crash) is not a pass.
refused() {
  set +e; python3 -I "${S}" guard --account "$1" --allowed "$2" 2> "${T}/guard.err"; rc=$?; set -e
  if [ "${rc}" -ne 1 ] || ! grep -q "$3" "${T}/guard.err"; then fail "guard $1 / '$2': rc ${rc}, $(cat "${T}/guard.err")"; fi
}
refused 333333333333 "222222222222,111111111111" "is not in allowed-account-ids"
refused 11111111111 "111111111111" "is not in allowed-account-ids"
refused 111111111111 " , " "allowed-account-ids is empty"

# --- detonate with a fake stratus: cloudtrail-stop is refused, ec2-download-user-data fails warm-up
cat > "${T}/stratus" <<'FAKE'
#!/usr/bin/env bash
case "$1 $2" in
  "detonate aws.defense-evasion.cloudtrail-stop") echo "api error AccessDenied: User is not authorized to perform: cloudtrail:StopLogging with an explicit deny in a service control policy"; exit 1 ;;
  "detonate aws.exfiltration.ec2-share-ebs-snapshot") echo "api error AccessDenied: User is not authorized to perform: ec2:ModifySnapshotAttribute because no identity-based policy allows it"; exit 1 ;;
  "detonate aws.credential-access.ec2-get-password-data") echo "timeout waiting for instance"; exit 3 ;;
  "detonate aws.persistence.iam-create-admin-user") echo "created key ASIA""ABCDEFGHIJKLMNOP token $(printf 'IQoJb3JpZ2luX2VjE%.0s' 1 2 3 4 5 6 7 8 9 10)"; exit 0 ;;  # split so secret scanners skip the fake id
  "warmup aws.discovery.ec2-download-user-data") echo "terraform apply failed"; exit 1 ;;
esac
echo "ok $1 $2"
FAKE
chmod +x "${T}/stratus"
python3 -I "${S}" detonate --platform aws --account 111111111111 --plan "${T}/plan.json" --stratus "${T}/stratus" --out "${T}/results.json" > "${T}/det.log"
got="$(jq -r '[.[] | .outcome] | join(" ")' "${T}/results.json")"
[ "${got}" = "detonated error prevented" ] || fail "detonate: ${got}"
jq -e '.[1].detonated_at == "" and (.[1].evidence | startswith("warm-up failed")) and (.[2].evidence | contains("explicit deny"))' "${T}/results.json" > /dev/null || fail "detonate: evidence"
grep -q "ASIA" "${T}/det.log" && fail "detonate: an access key id reached the log"
grep -q "IQoJb3JpZ2luX2VjE" "${T}/det.log" && fail "detonate: a session token reached the log"
grep -q "\[masked\]" "${T}/det.log" || fail "detonate: masking"

# An implicit deny is the run's role lacking the permission: error, not prevented. So is any other failure.
jq -c '[{technique: "aws.exfiltration.ec2-share-ebs-snapshot", tactic: "exfiltration", attack: "", rules: [], source: "x"},
        {technique: "aws.credential-access.ec2-get-password-data", tactic: "credential-access", attack: "", rules: [], source: "x"}]' -n > "${T}/plan2.json"
python3 -I "${S}" detonate --platform aws --account 111111111111 --plan "${T}/plan2.json" --stratus "${T}/stratus" --out "${T}/r2.json" > /dev/null
jq -e '[.[] | .outcome] == ["error", "error"] and (.[0].evidence | contains("lacks the permission")) and (.[1].evidence == "detonation failed (exit 3)")' "${T}/r2.json" > /dev/null || fail "detonate: implicit deny and failure $(jq -c '[.[] | [.outcome, .evidence]]' "${T}/r2.json")"

# --- check: an alert check per outcome
cp "${T}/results.json" "${T}/r0.json"
# shellcheck disable=SC2016 # $1 belongs to the generated script
printf '#!/bin/sh\necho "finding abc for $1"\nexit 0\n' > "${T}/found"; chmod +x "${T}/found"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/found" --summary "${T}/summary.md" --github-output "${T}/gho" > /dev/null
jq -e '.[0].outcome == "detected" and .[0].evidence == "finding abc for aws.persistence.iam-create-admin-user" and .[0].stale_rules == [] and .[1].stale_rules == [] and .[2].stale_rules == ["rule-d"]' "${T}/results.json" > /dev/null || fail "check: detected $(jq -c '[.[] | .stale_rules]' "${T}/results.json")"
grep -q "rule-d: expects detected, recorded prevented" "${T}/summary.md" || fail "check: duplicate-source stale rule"
for want in detected-count=1 prevented-count=1 error-count=1 missed-count=0; do
  grep -qx "${want}" "${T}/gho" || fail "check: outputs $(tr '\n' ' ' < "${T}/gho")"
done
grep -q "Prevention rate 50%, detection rate 50% (2 techniques with an outcome" "${T}/summary.md" || fail "check: rates"

cp "${T}/r0.json" "${T}/results.json"
printf '#!/bin/sh\necho "nothing"\nexit 1\n' > "${T}/none"; chmod +x "${T}/none"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/none" --summary "${T}/summary.md" > /dev/null
jq -e '.[0].outcome == "missed" and .[0].stale_rules == ["rule-a"]' "${T}/results.json" > /dev/null || fail "check: missed"
grep -q "rule-a: expects detected, recorded missed" "${T}/summary.md" || fail "check: stale list"

cp "${T}/r0.json" "${T}/results.json"
printf '#!/bin/sh\nexit 7\n' > "${T}/broken"; chmod +x "${T}/broken"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/broken" > /dev/null
jq -e '.[0].outcome == "error" and .[0].evidence == "alert check exited 7"' "${T}/results.json" > /dev/null || fail "check: broken alert check"

cp "${T}/r0.json" "${T}/results.json"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/missing-script" > /dev/null
jq -e '.[0].outcome == "error" and (.[0].evidence | startswith("alert check could not run"))' "${T}/results.json" > /dev/null || fail "check: missing alert check"

cp "${T}/r0.json" "${T}/results.json"
python3 -I "${S}" check --results "${T}/results.json" --summary "${T}/s2.md" > /dev/null
jq -e '.[0].outcome == "logged" and .[0].stale_rules == []' "${T}/results.json" > /dev/null || fail "check: no alert check (logged judges no rule)"
grep -q "set .alert-check-script." "${T}/s2.md" || fail "check: no-check hint"

# --- dry run: nothing executed, every planned technique logged
python3 -I "${S}" detonate --platform aws --account 111111111111 --plan "${T}/plan.json" --stratus /nonexistent --dry-run --out "${T}/dry.json" > /dev/null
python3 -I "${S}" check --results "${T}/dry.json" --alert-check "${T}/broken" --dry-run --summary "${T}/s3.md" > /dev/null
[ "$(jq -r '[.[] | .outcome] | unique | join(" ")' "${T}/dry.json")" = "logged" ] || fail "dry run outcomes"
grep -q "(dry run)" "${T}/s3.md" || fail "dry run summary"

# --- issues.sh with a fake gh: one new issue, one comment on an open issue, nothing in a non-private repo
mkdir -p "${T}/bin"
cat > "${T}/bin/gh" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "${GH_LOG}"
case "$1 $2" in
  "api repos/"*) echo "${FAKE_VISIBILITY}" ;;
  "issue list") [ "${TITLE}" = "Validation miss: aws.persistence.iam-create-admin-user" ] && echo 41 ;;
esac
exit 0
FAKE
chmod +x "${T}/bin/gh"
jq '[.[0] + {outcome: "missed"}, .[2] + {outcome: "missed"}, .[1]]' "${T}/r0.json" > "${T}/missed.json"
run_issues() { GH_LOG="${T}/gh.log" FAKE_VISIBILITY="$1" PATH="${T}/bin:${PATH}" REPO=o/r RESULTS="${T}/missed.json" RUN_URL=https://run \
  .github/actions/stratus/issues.sh > "${T}/issues.out"; }
: > "${T}/gh.log"; run_issues private
grep -q "^issue comment 41 -R o/r --body Missed again. " "${T}/gh.log" || fail "issues: no comment on the open issue"
grep -q "^issue create -R o/r --title Validation miss: aws.defense-evasion.cloudtrail-stop --label security-finding,sla:high,validation:miss --body " "${T}/gh.log" || fail "issues: create $(grep create "${T}/gh.log")"
grep -q "Expected to fire: detection rule \`rule-c\` (expects prevented), detection rule \`rule-d\` (expects detected)." "${T}/gh.log" || fail "issues: rules in the body"
[ "$(grep -c '^issue \(create\|comment\)' "${T}/gh.log")" = 2 ] || fail "issues: the error technique must not open an issue"
: > "${T}/gh.log"; run_issues internal
grep -q "^issue" "${T}/gh.log" && fail "issues: filed in an internal repository"
grep -q "is not private" "${T}/issues.out" || fail "issues: internal warning"

# --- the example techniques file is well formed
python3 -I "${S}" plan --platform aws --techniques-file examples/stratus/techniques.txt --out "${T}/ex.json" > /dev/null
[ "$(jq length "${T}/ex.json")" = 5 ] || fail "example techniques file"
echo "stratus tests passed"
