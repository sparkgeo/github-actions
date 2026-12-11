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
printf '# comment\naws.persistence.iam-create-admin-user  # dup\n\naws.discovery.ec2-download-user-data\n' > "${T}/techniques.txt"
printf '| aws.persistence.iam-create-admin-user | x |\n| aws.discovery.ec2-download-user-data | x |\n| aws.defense-evasion.cloudtrail-stop | x |\n' > "${T}/known.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/techniques.txt" --tests-dir "${T}/tests" --known "${T}/known.txt" --out "${T}/plan.json"
got="$(jq -r '[.[] | "\(.technique)=\(.rule)=\(.expect)"] | join(" ")' "${T}/plan.json")"
[ "${got}" = "aws.persistence.iam-create-admin-user=rule-a=detected aws.discovery.ec2-download-user-data== aws.defense-evasion.cloudtrail-stop=rule-c=prevented" ] || fail "plan: ${got}"

printf 'aws.discovery.not-a-real-one\n' > "${T}/bad.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/bad.txt" --known "${T}/known.txt" --out "${T}/x.json" > "${T}/out" && fail "plan accepted an unknown technique"
grep -q "not in .stratus list." "${T}/out" || fail "plan: unknown technique message"
printf 'gcp.discovery.enumerate-permissions\n' > "${T}/bad.txt"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/bad.txt" --out "${T}/x.json" > "${T}/out" && fail "plan accepted another platform's technique"
grep -q "is not a aws Stratus technique id" "${T}/out" || fail "plan: platform message"
python3 -I "${S}" plan --platform aws --techniques-file "${T}/missing.txt" --tests-dir "${T}/none" --out "${T}/x.json" 2> /dev/null && fail "plan accepted an empty technique list"

# --- guard
python3 -I "${S}" guard --account 111111111111 --allowed "222222222222, 111111111111" > /dev/null || fail "guard refused an allowed account"
python3 -I "${S}" guard --account 333333333333 --allowed "222222222222,111111111111" 2> /dev/null && fail "guard allowed an unlisted account"
python3 -I "${S}" guard --account 11111111111 --allowed "111111111111" 2> /dev/null && fail "guard matched a prefix"
python3 -I "${S}" guard --account 111111111111 --allowed " , " 2> /dev/null && fail "guard allowed an empty list"

# --- detonate with a fake stratus: cloudtrail-stop is refused, ec2-download-user-data fails warm-up
cat > "${T}/stratus" <<'FAKE'
#!/usr/bin/env bash
case "$1 $2" in
  "detonate aws.defense-evasion.cloudtrail-stop") echo "api error AccessDenied: User is not authorized to perform: cloudtrail:StopLogging with an explicit deny"; exit 1 ;;
  "warmup aws.discovery.ec2-download-user-data") echo "terraform apply failed"; exit 1 ;;
esac
echo "ok $1 $2"
FAKE
chmod +x "${T}/stratus"
python3 -I "${S}" detonate --platform aws --account 111111111111 --plan "${T}/plan.json" --stratus "${T}/stratus" --out "${T}/results.json" > /dev/null
got="$(jq -r '[.[] | .outcome] | join(" ")' "${T}/results.json")"
[ "${got}" = "detonated error prevented" ] || fail "detonate: ${got}"
jq -e '.[1].detonated_at == "" and (.[1].evidence | startswith("warm-up failed")) and (.[2].evidence | contains("AccessDenied"))' "${T}/results.json" > /dev/null || fail "detonate: evidence"

# --- check: an alert check per outcome
cp "${T}/results.json" "${T}/r0.json"
# shellcheck disable=SC2016 # $1 belongs to the generated script
printf '#!/bin/sh\necho "finding abc for $1"\nexit 0\n' > "${T}/found"; chmod +x "${T}/found"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/found" --summary "${T}/summary.md" --github-output "${T}/gho" > /dev/null
jq -e '.[0].outcome == "detected" and .[0].evidence == "finding abc for aws.persistence.iam-create-admin-user" and .[0].stale == false and .[2].stale == false' "${T}/results.json" > /dev/null || fail "check: detected"
for want in detected-count=1 prevented-count=1 error-count=1 missed-count=0; do
  grep -qx "${want}" "${T}/gho" || fail "check: outputs $(tr '\n' ' ' < "${T}/gho")"
done
grep -q "Prevention rate 50%, detection rate 50% (2 techniques with an outcome" "${T}/summary.md" || fail "check: rates"

cp "${T}/r0.json" "${T}/results.json"
printf '#!/bin/sh\necho "nothing"\nexit 1\n' > "${T}/none"; chmod +x "${T}/none"
python3 -I "${S}" check --results "${T}/results.json" --alert-check "${T}/none" --summary "${T}/summary.md" > /dev/null
jq -e '.[0].outcome == "missed" and .[0].stale == true' "${T}/results.json" > /dev/null || fail "check: missed"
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
jq -e '.[0].outcome == "logged"' "${T}/results.json" > /dev/null || fail "check: no alert check"
grep -q "set .alert-check-script." "${T}/s2.md" || fail "check: no-check hint"

# --- dry run: nothing executed, every planned technique logged
python3 -I "${S}" detonate --platform aws --account 111111111111 --plan "${T}/plan.json" --stratus /nonexistent --dry-run --out "${T}/dry.json" > /dev/null
python3 -I "${S}" check --results "${T}/dry.json" --alert-check "${T}/broken" --dry-run --summary "${T}/s3.md" > /dev/null
[ "$(jq -r '[.[] | .outcome] | unique | join(" ")' "${T}/dry.json")" = "logged" ] || fail "dry run outcomes"
grep -q "(dry run)" "${T}/s3.md" || fail "dry run summary"

# --- the example techniques file is well formed
python3 -I "${S}" plan --platform aws --techniques-file examples/stratus/techniques.txt --out "${T}/ex.json" > /dev/null
[ "$(jq length "${T}/ex.json")" = 5 ] || fail "example techniques file"
echo "stratus tests passed"
