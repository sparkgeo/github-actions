#!/usr/bin/env bash
# Checks the serverless policy pack with a real checkov run over the pass and
# fail fixtures (Terraform and CloudFormation), serverless-roles.py over the
# templates, and, when trivy is on PATH (always in CI), the package scan over
# the unpacked layer fixture. Tool paths via CHECKOV and TRIVY.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
POLICIES="${ROOT}/policies/serverless"
ROLES="${ROOT}/.github/actions/checkov/serverless-roles.py"
CHECKOV="${CHECKOV:-checkov}"
TRIVY="${TRIVY:-trivy}"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Same parsing as serverless-scan.yml's "Resolve policy checks" step.
CHECKS="$(grep -oE '^CKV[A-Z0-9_]*' "${POLICIES}/checks.txt" | paste -sd, -)"
[ -n "${CHECKS}" ] || fail "checks.txt parsed to nothing"
CUSTOM="$(grep -hoE '(id: |ID = )"SPK_SLS_[0-9]+"' "${POLICIES}"/*.yaml "${POLICIES}"/*.py | grep -oE 'SPK_SLS_[0-9]+' | sort -u | paste -sd, -)"
[ "${CUSTOM}" = "SPK_SLS_1,SPK_SLS_3" ] || fail "custom policy ids: ${CUSTOM}"

echo "== every curated id exists in this checkov (--check ignores unknown ids)"
"${CHECKOV}" -l 2>/dev/null | grep -oE '\bCKV_AWS_[0-9]+\b' | sort -u > "${TMP}/known"
missing="$(tr , '\n' <<< "${CHECKS}" | grep -vxFf "${TMP}/known" || true)"
[ -z "${missing}" ] || fail "unknown to checkov $("${CHECKOV}" --version): ${missing}"

scan() {  # <framework> <fixture> -> $TMP/<framework>-<fixture>.json
  "${CHECKOV}" -d "${FIX}/$1/$2" --framework "$1" --external-checks-dir "${POLICIES}" \
    --check "${CHECKS},${CUSTOM}" --skip-download -o json > "${TMP}/$1-$2.json" 2>/dev/null || true
  [ -s "${TMP}/$1-$2.json" ] || fail "checkov produced no JSON for $1/$2"
}
failed_set() { jq -r '[.results.failed_checks[]? | "\(.check_id) \(.resource)"] | sort | join("\n")' "${TMP}/$1.json"; }

echo "== terraform pass: zero findings"
scan terraform pass
[ -z "$(failed_set terraform-pass)" ] || fail "terraform pass has findings:
$(failed_set terraform-pass)"
[ "$(jq '[.results.passed_checks[]? | select(.check_id | startswith("SPK_SLS"))] | length' "${TMP}/terraform-pass.json")" = "2" ] || fail "both custom policies must evaluate on the pass fixture"

echo "== terraform fail: role from a literal ARN, no log group wiring, wildcard policy, no DLQ"
scan terraform fail
expected="$(cat <<'EOT'
CKV_AWS_115 aws_lambda_function.export
CKV_AWS_116 aws_lambda_function.export
CKV_AWS_173 aws_lambda_function.export
CKV_AWS_274 aws_iam_role_policy_attachment.admin
CKV_AWS_288 aws_iam_role_policy.shared
CKV_AWS_289 aws_iam_role_policy.shared
CKV_AWS_290 aws_iam_role_policy.shared
CKV_AWS_355 aws_iam_role_policy.shared
CKV_AWS_45 aws_lambda_function.export
CKV_AWS_66 aws_cloudwatch_log_group.export
SPK_SLS_1 aws_lambda_function.export
SPK_SLS_3 aws_lambda_function.export
EOT
)"
actual="$(failed_set terraform-fail)"
[ "${actual}" = "${expected}" ] || fail "terraform fail findings differ:
${actual}"

echo "== cloudformation pass: zero findings"
scan cloudformation pass
[ -z "$(failed_set cloudformation-pass)" ] || fail "cloudformation pass has findings:
$(failed_set cloudformation-pass)"
[ "$(jq '[.results.passed_checks[]? | select(.check_id | startswith("SPK_SLS"))] | length' "${TMP}/cloudformation-pass.json")" = "2" ] || fail "both custom policies must evaluate on the cloudformation pass fixture"

echo "== cloudformation fail: shared role passes the graph policy (the script catches it), orphan ARN fails it"
scan cloudformation fail
expected="$(cat <<'EOT'
CKV_AWS_108 AWS::IAM::Role.SharedRole
CKV_AWS_109 AWS::IAM::Role.SharedRole
CKV_AWS_111 AWS::IAM::Role.SharedRole
CKV_AWS_115 AWS::Lambda::Function.ExportFunction
CKV_AWS_115 AWS::Lambda::Function.OrphanFunction
CKV_AWS_115 AWS::Lambda::Function.ReportFunction
CKV_AWS_116 AWS::Lambda::Function.ExportFunction
CKV_AWS_116 AWS::Lambda::Function.OrphanFunction
CKV_AWS_116 AWS::Lambda::Function.ReportFunction
CKV_AWS_173 AWS::Lambda::Function.ExportFunction
CKV_AWS_45 AWS::Lambda::Function.ExportFunction
CKV_AWS_66 AWS::Logs::LogGroup.ExportLogGroup
SPK_SLS_1 AWS::Lambda::Function.OrphanFunction
SPK_SLS_3 AWS::Lambda::Function.ExportFunction
SPK_SLS_3 AWS::Lambda::Function.OrphanFunction
SPK_SLS_3 AWS::Lambda::Function.ReportFunction
EOT
)"
actual="$(failed_set cloudformation-fail)"
[ "${actual}" = "${expected}" ] || fail "cloudformation fail findings differ:
${actual}"

echo "== SPK_SLS_1 reads the function's own Role: a literal ARN fails even when another role references the function"
mkdir -p "${TMP}/reverse"
cat > "${TMP}/reverse/template.json" <<'EOT'
{"Resources": {
  "Orphan": {"Type": "AWS::Lambda::Function", "Properties": {"Role": "arn:aws:iam::123456789012:role/hand-made", "Runtime": "python3.12", "Handler": "a.h", "Code": {"ZipFile": "x"}}},
  "SamOwn": {"Type": "AWS::Serverless::Function", "Properties": {"Runtime": "python3.12", "Handler": "a.h", "CodeUri": "."}},
  "SfnRole": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {}, "Policies": [{"PolicyName": "p", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": {"Fn::GetAtt": ["Orphan", "Arn"]}}]}}]}}
}}
EOT
"${CHECKOV}" -d "${TMP}/reverse" --framework cloudformation --external-checks-dir "${POLICIES}" --check SPK_SLS_1 --skip-download -o json > "${TMP}/reverse.json" 2>/dev/null || true
[ "$(jq -r '[.results.failed_checks[]? | .resource] | join(",")' "${TMP}/reverse.json")" = "AWS::Lambda::Function.Orphan" ] || fail "SPK_SLS_1 literal ARN with a reverse edge"
[ "$(jq -r '[.results.passed_checks[]? | .resource] | join(",")' "${TMP}/reverse.json")" = "AWS::Serverless::Function.SamOwn" ] || fail "SPK_SLS_1 must pass a SAM function without Role"

echo "== SPK_SLS_1 refuses external roles: a Parameter Ref, a non-role GetAtt, an ARN naming a role aws_iam_role.x"
mkdir -p "${TMP}/external-cfn" "${TMP}/external-tf"
cat > "${TMP}/external-cfn/template.yaml" <<'EOT'
Parameters:
  RoleArn:
    Type: String
    Default: arn:aws:iam::123456789012:role/outside
  CallerRoleArn:
    Type: String
Resources:
  Own:
    Type: AWS::IAM::Role
  Lookup:
    Type: Custom::RoleLookup
  ByParameter:
    Type: AWS::Lambda::Function
    Properties: {Role: !Ref RoleArn}
  ByCallerParameter:
    Type: AWS::Lambda::Function
    Properties: {Role: !Ref CallerRoleArn}
  ByCustom:
    Type: AWS::Lambda::Function
    Properties: {Role: !GetAtt Lookup.Arn}
  ByOwn:
    Type: AWS::Lambda::Function
    Properties: {Role: !GetAtt Own.Arn}
EOT
"${CHECKOV}" -d "${TMP}/external-cfn" --framework cloudformation --external-checks-dir "${POLICIES}" --check SPK_SLS_1 --skip-download -o json > "${TMP}/external-cfn.json" 2>/dev/null || true
[ "$(jq -r '[.results.failed_checks[]? | .resource] | sort | join(",")' "${TMP}/external-cfn.json")" = "AWS::Lambda::Function.ByCallerParameter,AWS::Lambda::Function.ByCustom,AWS::Lambda::Function.ByParameter" ] || fail "SPK_SLS_1 external CloudFormation roles: $(jq -c '[.results.failed_checks[]? | .resource]' "${TMP}/external-cfn.json")"
[ "$(jq -r '[.results.passed_checks[]? | .resource] | join(",")' "${TMP}/external-cfn.json")" = "AWS::Lambda::Function.ByOwn" ] || fail "SPK_SLS_1 must pass !GetAtt of a role in the template"
cat > "${TMP}/external-tf/main.tf" <<'EOT'
variable "role_arn" {
  default = "arn:aws:iam::123456789012:role/aws_iam_role.fake.arn"
}
resource "aws_lambda_function" "external" {
  function_name = "external"
  role          = var.role_arn
}
EOT
"${CHECKOV}" -d "${TMP}/external-tf" --framework terraform --external-checks-dir "${POLICIES}" --check SPK_SLS_1 --skip-download -o json > "${TMP}/external-tf.json" 2>/dev/null || true
[ "$(jq -r '[.results.failed_checks[]? | .resource] | join(",")' "${TMP}/external-tf.json")" = "aws_lambda_function.external" ] || fail "SPK_SLS_1 must fail an external ARN that contains aws_iam_role."

echo "== serverless-roles.py: shared role across functions"
set +e; python3 -I "${ROLES}" --template "${FIX}/cloudformation/fail" --fail > "${TMP}/roles.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 1 ] || fail "roles fail rc ${rc}: $(cat "${TMP}/roles.log")"
grep -q '^::error file=.*/cloudformation/fail/template.json,title=serverless-roles SPK_SLS_1::role SharedRole is shared by 2 functions (ExportFunction, ReportFunction)' "${TMP}/roles.log" || fail "shared role annotation: $(cat "${TMP}/roles.log")"
grep -q '^serverless-roles: 3 functions, 1 shared role(s), 0 YAML template(s) skipped' "${TMP}/roles.log" || fail "roles summary"
python3 -I "${ROLES}" --template "${FIX}/cloudformation/pass/template.json" --fail > "${TMP}/roles-pass.log" 2>&1 || fail "roles pass: $(cat "${TMP}/roles-pass.log")"
# A template symlinked out of the workspace and temp dirs is refused, not read.
mkdir -p "${TMP}/escape"; ln -s /etc/hostname "${TMP}/escape/template.json"
set +e; python3 -I "${ROLES}" --template "${TMP}/escape" > "${TMP}/roles-escape.log" 2>&1; rc=$?; set -e
[ "${rc}" -ne 0 ] || fail "symlink out of the workspace was read: $(cat "${TMP}/roles-escape.log")"
grep -q 'outside the workspace' "${TMP}/roles-escape.log" || fail "symlink refusal message: $(cat "${TMP}/roles-escape.log")"
# sam build writes YAML with short-form tags. One role reached three ways
# (Globals, !GetAtt Role.Arn, !Ref) is still one shared role; a SAM function
# with no Role anywhere gets its own role from SAM and is not counted.
mkdir -p "${TMP}/sam"
cat > "${TMP}/sam/template.yaml" <<'EOT'
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Role: !GetAtt AppRole.Arn
Resources:
  AppRole:
    Type: AWS::IAM::Role
  A:
    Type: AWS::Serverless::Function
  B:
    Type: AWS::Lambda::Function
    Properties:
      Role: !GetAtt AppRole.Arn
  C:
    Type: AWS::Lambda::Function
    Properties:
      Role: {"Fn::GetAtt": ["AppRole", "Arn"]}
EOT
if python3 -I -c 'import yaml' 2> /dev/null; then
  set +e; python3 -I "${ROLES}" --template "${TMP}/sam" --fail > "${TMP}/roles-yaml.log" 2>&1; rc=$?; set -e
  [ "${rc}" -eq 1 ] || fail "sam yaml rc ${rc}: $(cat "${TMP}/roles-yaml.log")"
  grep -q 'role AppRole is shared by 3 functions (A, B, C)' "${TMP}/roles-yaml.log" || fail "sam yaml shared role: $(cat "${TMP}/roles-yaml.log")"
else
  echo "PyYAML not installed; SAM YAML case skipped"
fi
set +e; python3 -I "${ROLES}" --template "${TMP}/no-such-dir" --fail > "${TMP}/roles-missing.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 2 ] || fail "missing template path must exit 2, got ${rc}"
mkdir -p "${TMP}/empty"
set +e; python3 -I "${ROLES}" --template "${TMP}/empty" --fail > "${TMP}/roles-empty.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=serverless-roles::no Lambda function found' "${TMP}/roles-empty.log"; } || fail "no functions with --fail must fail"
# Logical ids come from the PR: a newline must not start a workflow command.
printf '{"Resources": {"R": {"Type": "AWS::IAM::Role"}, "X\\n::error::pwn": {"Type": "AWS::Lambda::Function", "Properties": {"Role": {"Ref": "R"}}}, "Y": {"Type": "AWS::Lambda::Function", "Properties": {"Role": {"Ref": "R"}}}}}' > "${TMP}/hostile.json"
python3 -I "${ROLES}" --template "${TMP}/hostile.json" > "${TMP}/roles-hostile.log" 2>&1 || true
! grep -q '^::error::pwn' "${TMP}/roles-hostile.log" || fail "logical id injected a workflow command"
grep -q 'X%0A::error::pwn' "${TMP}/roles-hostile.log" || fail "logical id not escaped: $(cat "${TMP}/roles-hostile.log")"
set +e; python3 -I "${ROLES}" --template "${FIX}/cloudformation/fail" > "${TMP}/roles-nofail.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "without --fail the script reports only"

if [ -n "${CI:-}" ] || command -v "${TRIVY}" > /dev/null; then  # required in CI
  echo "== package scan: rootfs finds the vendored idna 2.7 in the unpacked layer"
  "${TRIVY}" rootfs --scanners vuln -f json -q "${FIX}/package" > "${TMP}/trivy.json" 2>/dev/null || fail "trivy run"
  [ "$(jq '[.Results[]?.Vulnerabilities[]? | select(.PkgName == "idna" and .InstalledVersion == "2.7")] | length' "${TMP}/trivy.json")" -ge 1 ] \
    || fail "trivy rootfs found no idna 2.7 advisory in the package fixture"
else
  echo "trivy not on PATH; package scan skipped (ci.yml runs it)"
fi

echo "all serverless-scan checks passed"
