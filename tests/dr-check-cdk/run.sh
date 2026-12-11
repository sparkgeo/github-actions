#!/usr/bin/env bash
# DR check for CDK (issue #94): report.py on a validation report recorded
# with cdk-nag 3.0.2 and aws-cdk-lib 2.273.0 from fixtures/app. The app has
# 8 resilience violations (RDS: backup plan, multi-AZ; DynamoDB: backup
# plan, PITR; S3: replication x3, versioning) and 2 acknowledged versioning
# findings, one with a real reason and one with "ok". Needs python3 and jq.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
# Stack frames were recorded with a placeholder for the app directory.
sed "s#@APP@#${HERE}/fixtures/app#g" "${HERE}/fixtures/validation-report.json" > "${WORK}/report.json"
cd "${ROOT}"
report() {
  status=0
  python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/report.json" --comment "${WORK}/comment.md" "$@" \
    > "${WORK}/out" 2> "${WORK}/err" || status=$?
}
count() { grep "^$1-count=" "${WORK}/out" | cut -d= -f2; }

report --rules policies/dr/cdk-nag-rules.txt
check "default subset: 8 violations, 2 acknowledged, 1 weak, nothing strict" \
  "$(count violation)/$(count acknowledged)/$(count weak)/$(count blocking)/${status}" "8/2/1/0/0"
check "annotation points at the line that created the RDS instance" \
  "$(grep -c '^::warning file=tests/dr-check-cdk/fixtures/app/app.js,line=18,title=cdk-nag RDSMultiAZSupport::DrFixture/Database/Resource' "${WORK}/err")" "1"
check "the weak acknowledgement is reported" "$(grep -c "title=cdk-nag S3BucketVersioningEnabled acknowledged without a real reason::DrFixture/Cache/Resource: reason 'ok'" "${WORK}/err")" "1"
check "the PR comment starts with its marker, which names the app directory" "$(head -n 1 "${WORK}/comment.md")" "<!-- dr-check-cdk . -->"
check "the PR comment has the totals and one row per finding" "$(grep -c '^8 violation(s), 2 acknowledged (1 with a reason under 20 characters), 0 blocking\.$' "${WORK}/comment.md")/$(grep -c '^| `' "${WORK}/comment.md")" "1/10"

report --rules policies/dr/cdk-nag-rules.txt --strict RDSMultiAZSupport
check "strict RDSMultiAZSupport blocks" "$(count blocking)/${status}/$(grep -c '^::error .*RDSMultiAZSupport' "${WORK}/err")" "1/1/1"
report --rules policies/dr/cdk-nag-rules.txt --strict NIST.800.53.R5-S3BucketVersioningEnabled
check "strict versioning: the violation and the weak acknowledgement block, the real one does not" "$(count blocking)/${status}" "2/1"
report --rules DynamoDBPITREnabled
check "a custom rule list narrows the report" "$(count violation)/$(count acknowledged)" "1/0"
report --rules DynamoDBPITREnabled --strict RDSMultiAZSupport
check "a strict rule outside the list is added with a warning" "$(count blocking)/$(grep -c 'strict-rules not in the reported rules' "${WORK}/err")" "1/1"
report --rules VPCNoUnrestrictedRouteToIGW
check "a frame inside node_modules is skipped for the app's own line" "$(grep -c '^::warning file=tests/dr-check-cdk/fixtures/app/app.js,line=17,' "${WORK}/err")" "2"
report --rules VPCSubnetAutoAssignPublicIpDisabled
check "a construct with no stack trace is annotated at the app root, with no line" "$(grep -c '^::warning file=\.,title=' "${WORK}/err")" "2"
report --rules policies/dr/cdk-nag-rules.txt --min-reason 3
check "--min-reason sets the weak boundary ('ok' is 2 characters)" "$(count weak)" "1"
report --rules policies/dr/cdk-nag-rules.txt --min-reason 2
check "a reason as long as --min-reason is not weak" "$(count weak)" "0"
report --rules policies/dr/missing.txt
check "a rules file that does not exist fails with 2" "${status}/$(grep -c 'does not exist' "${WORK}/err")" "2/1"
report --rules policies/dr/cdk-nag-rules.txt --strict 'RDSMultiAZSupport,RDS Multi AZ'
check "a strict name that is not a rule name fails with 2" "${status}/$(grep -c 'not cdk-nag rule names' "${WORK}/err")" "2/1"
echo 'not json' > "${WORK}/bad.json"
status=0; python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/bad.json" --rules RDSMultiAZSupport > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "an unreadable report fails with 2 and prints no counts" "${status}/$(grep -c 'count=' "${WORK}/out" || true)" "2/0"
jq '(.pluginReports[] | select(.pluginName | startswith("NIST")) | .violations[] | select(.ruleName | endswith("RDSMultiAZSupport")) | .violatingConstructs[0].constructPath) = "A|B\n::error::forged"' "${WORK}/report.json" > "${WORK}/inject.json"
status=0; python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/inject.json" --rules RDSMultiAZSupport --comment "${WORK}/comment.md" > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "a newline in a construct path cannot start a workflow command" "$(grep -c '^::error::forged' "${WORK}/err" || true)/$(grep -c 'A|B%0A::error::forged' "${WORK}/err")" "0/1"
# shellcheck disable=SC2016  # backticks are literal Markdown here
check "a pipe or newline in a construct path stays in one table row" "$(grep -c '^| `RDSMultiAZSupport` | `A\\|B ::error::forged`' "${WORK}/comment.md")" "1"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); p=[x for x in r["pluginReports"] if x["pluginName"].startswith("NIST")][0]; v=[x for x in p["violations"] if x["ruleName"].endswith("RDSMultiAZSupport")][0]; v["violatingConstructs"]=v["violatingConstructs"]*250; json.dump(r,open(sys.argv[2],"w"))' "${WORK}/report.json" "${WORK}/big.json"
status=0; python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/big.json" --rules policies/dr/cdk-nag-rules.txt --comment "${WORK}/comment.md" > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "the PR comment is capped at 200 rows and says where the rest are" "$(grep -c '^| `' "${WORK}/comment.md")/$(grep -c 'more row(s) are in the job summary' "${WORK}/comment.md")" "200/1"
echo '{"pluginReports":[{"pluginName":"CloudFormation Validate","violations":[]}]}' > "${WORK}/nonist.json"
status=0; python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/nonist.json" --rules RDSMultiAZSupport --comment "${WORK}/comment.md" > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "a report with no NIST plugin warns and says so in the comment" "${status}/$(grep -c 'no NIST.800.53.R5 plugin report' "${WORK}/err")/$(grep -c 'No NIST 800-53 plugin report' "${WORK}/comment.md")" "0/1/1"
status=0; python3 -I .github/actions/cdk-nag/report.py --report "${WORK}/nonist.json" --rules RDSMultiAZSupport --strict RDSMultiAZSupport > "${WORK}/out" 2> "${WORK}/err" || status=$?
check "strict-rules with no NIST plugin report fail closed with 2" "${status}/$(grep -c 'strict-rules are set but the validation report has no NIST.800.53.R5 plugin report' "${WORK}/err")" "2/1"
report --rules RDSLoggingEnabled --strict RDSLoggingEnabled
check "a rule named Rule[finding] matches rules and strict-rules on Rule" "$(count violation)/$(count blocking)" "2/2"
check "the fixture's aws-cdk matches the composite's cdk-version default" "$(jq -r '.devDependencies["aws-cdk"] // .dependencies["aws-cdk"]' tests/dr-check-cdk/fixtures/app/package.json)" "$(sed -n '/^  cdk-version:/,/default:/s/^ *default: "\(.*\)"$/\1/p' .github/actions/cdk-nag/action.yml)"

exit "${fail}"
