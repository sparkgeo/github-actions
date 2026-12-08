#!/usr/bin/env bash
# Checks the AI-service policy pack (issue #189) with a real checkov run over
# the pass and fail fixtures, then ai-logging.py (SPK_AI_1) over both. Tool
# path via CHECKOV. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
POLICIES="${ROOT}/policies/ai"
LOGGING="${ROOT}/.github/actions/checkov/ai-logging.py"
CHECKOV="${CHECKOV:-checkov}"
FIX="${HERE}/fixtures/ai"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

CHECKS="$(grep -oE '^CKV[A-Z0-9_]*' "${POLICIES}/checks.txt" | paste -sd, -)"
[ -n "${CHECKS}" ] || fail "checks.txt parsed to nothing"
# The custom-id parse is iac-scan.yml's own line, so the two cannot drift.
resolve="$(grep -m1 -E '^ +custom="\$\(grep -rhoE' "${ROOT}/.github/workflows/iac-scan.yml")"
[ -n "${resolve}" ] || fail "custom-id parse not found in iac-scan.yml"
# shellcheck disable=SC2034,SC2154  # dir is read and custom set by the eval'd line
dir="${POLICIES}"
eval "${resolve}"
# shellcheck disable=SC2154
CUSTOM="${custom}"
expected_custom="$(printf '%s\n' "${POLICIES}"/spk_ai_*.yaml | sed -E 's|.*/spk_ai_([0-9]+)\.yaml|SPK_AI_\1|' | sort -u | paste -sd, -)"
[ "${CUSTOM}" = "${expected_custom}" ] || fail "custom policy ids: '${CUSTOM}', files: '${expected_custom}'"
dupes="$(grep -oE '^CKV[A-Z0-9_]*' "${POLICIES}/checks.txt" | sort | uniq -d)"
[ -z "${dupes}" ] || fail "duplicate ids in checks.txt: ${dupes}"

echo "== every curated id exists in this checkov (--check ignores unknown ids)"
"${CHECKOV}" -l --framework terraform 2>/dev/null | grep -oE '\bCKV2?_[A-Z]+_[0-9]+\b' | sort -u > "${TMP}/known"
missing="$(tr , '\n' <<< "${CHECKS}" | grep -vxFf "${TMP}/known" || true)"
[ -z "${missing}" ] || fail "unknown to checkov $("${CHECKOV}" --version): ${missing}"

scan() {  # <fixture> -> $TMP/<fixture>.json
  "${CHECKOV}" -d "${FIX}/$1" --framework terraform --external-checks-dir "${POLICIES}" \
    --check "${CHECKS},${CUSTOM}" -o json > "${TMP}/$1.json" 2>/dev/null || true
  [ -s "${TMP}/$1.json" ] || fail "checkov produced no JSON for $1"
}
failed_set() { jq -r '[.results.failed_checks[]? | "\(.check_id) \(.resource)"] | sort | join("\n")' "${TMP}/$1.json"; }

echo "== pass fixture: zero findings across Bedrock, SageMaker, Vertex AI and Azure OpenAI"
scan pass
[ -z "$(failed_set pass)" ] || fail "pass fixture has findings:
$(failed_set pass)"
[ "$(jq '[.results.passed_checks[]? | .check_id] | unique | length' "${TMP}/pass.json")" -ge 14 ] || fail "too few checks evaluated on the pass fixture: $(jq '[.results.passed_checks[]? | .check_id] | unique' "${TMP}/pass.json")"

echo "== fail fixture: one finding per control"
scan fail
expected="$(cat <<'EOT'
CKV2_AZURE_22 azurerm_cognitive_account.openai
CKV_AWS_122 aws_sagemaker_notebook_instance.n
CKV_AWS_187 aws_sagemaker_notebook_instance.n
CKV_AWS_22 aws_sagemaker_notebook_instance.n
CKV_AWS_306 aws_sagemaker_notebook_instance.n
CKV_AWS_307 aws_sagemaker_notebook_instance.n
CKV_AWS_371 aws_sagemaker_notebook_instance.n
CKV_AWS_373 aws_bedrockagent_agent.a
CKV_AWS_383 aws_bedrockagent_agent.a
CKV_AZURE_134 azurerm_cognitive_account.openai
CKV_AZURE_236 azurerm_cognitive_account.openai
CKV_AZURE_238 azurerm_cognitive_account.openai
CKV_AZURE_247 azurerm_cognitive_account.openai
SPK_AI_2 google_vertex_ai_endpoint.e
SPK_AI_2 google_vertex_ai_endpoint.off
SPK_AI_3 azurerm_cognitive_account.openai
EOT
)"
actual="$(failed_set fail)"
[ "${actual}" = "${expected}" ] || fail "fail fixture findings differ:
${actual}"

echo "== ai-logging.py (SPK_AI_1): invocation logging declared with the Bedrock agent, or not"
log() {  # <name> <dir> [args...] -> rc in $rc, output in $TMP/log-<name>
  local name="$1" d="$2"; shift 2
  set +e; python3 -I "${LOGGING}" --directory "${d}" "$@" > "${TMP}/log-${name}" 2>&1; rc=$?; set -e
}
out() { cat "${TMP}/log-$1"; }
log pass "${FIX}/pass" --fail
[ "${rc}" -eq 0 ] || fail "pass rc ${rc}: $(out pass)"
grep -q '^ai-logging: 1 Bedrock resource(s), 0 skipped inline, invocation logging declared' "${TMP}/log-pass" || fail "pass summary: $(out pass)"
log fail "${FIX}/fail" --fail
[ "${rc}" -eq 1 ] || fail "fail rc ${rc}: $(out fail)"
grep -q '^::error file=.*/ai/fail/main.tf,title=checkov SPK_AI_1::aws_bedrockagent_agent.a is declared but no aws_bedrock_model_invocation_logging_configuration is' "${TMP}/log-fail" || fail "error annotation: $(out fail)"
log nofail "${FIX}/fail"
[ "${rc}" -eq 0 ] || fail "without --fail the script reports only"
grep -q '^::warning file=.*title=checkov SPK_AI_1::aws_bedrockagent_agent.a' "${TMP}/log-nofail" || fail "without --fail the finding is a warning: $(out nofail)"

echo "== ai-logging.py: suppression"
log skip "${FIX}/fail" --fail --skip-checks "CKV_AWS_1, SPK_AI_1"
{ [ "${rc}" -eq 0 ] && grep -q '^ai-logging: SPK_AI_1 skipped' "${TMP}/log-skip"; } || fail "skip-checks: rc ${rc} $(out skip)"
mkdir -p "${TMP}/inline"
printf 'resource "aws_bedrockagent_agent" "a" {\n  # checkov:skip=SPK_AI_1: logging owned by the landing zone\n  agent_name = "a"\n}\n\nresource "aws_bedrockagent_agent" "b" {\n  agent_name = "b"\n}\n' > "${TMP}/inline/main.tf"
log inline "${TMP}/inline" --fail
[ "${rc}" -eq 1 ] || fail "inline skip covers one resource only: rc ${rc}"
{ grep -q 'aws_bedrockagent_agent.b is declared' "${TMP}/log-inline" && ! grep -q 'aws_bedrockagent_agent.a is declared' "${TMP}/log-inline"; } || fail "inline skip: $(out inline)"
grep -q '^ai-logging: 1 Bedrock resource(s), 1 skipped inline' "${TMP}/log-inline" || fail "inline summary: $(out inline)"

echo "== ai-logging.py: scope"
mkdir -p "${TMP}/consumer/.sparkgeo-github-actions/tests" "${TMP}/consumer/infra"
cp -r "${FIX}/pass" "${FIX}/fail" "${TMP}/consumer/.sparkgeo-github-actions/tests/"
printf 'resource "aws_bedrockagent_agent" "mine" {\n  agent_name = "mine"\n}\n' > "${TMP}/consumer/infra/main.tf"
log nested "${TMP}/consumer" --fail
[ "${rc}" -eq 1 ] || fail "the composite checkout's logging resource must not satisfy the consumer: $(out nested)"
grep -q '^ai-logging: 1 Bedrock resource(s)' "${TMP}/log-nested" || fail "nested checkout scanned: $(out nested)"
mkdir -p "${TMP}/split/app" "${TMP}/split/baseline"
printf 'resource "aws_bedrockagent_agent" "a" {\n  agent_name = "a"\n}\nresource "aws_bedrockagent_agent" "b" {\n  agent_name = "b"\n}\n' > "${TMP}/split/app/main.tf"
printf 'resource "aws_bedrock_model_invocation_logging_configuration" "l" {\n}\n' > "${TMP}/split/baseline/main.tf"
log split "${TMP}/split" --fail
[ "${rc}" -eq 0 ] || fail "repo-wide: a logging config in another root counts: $(out split)"
rm "${TMP}/split/baseline/main.tf"
log split2 "${TMP}/split" --fail
[ "$(grep -c '^::error' "${TMP}/log-split2")" -eq 2 ] || fail "one error per Bedrock resource: $(out split2)"

echo "== ai-logging.py: .tf.json, unreadable files, outputs"
mkdir -p "${TMP}/json"
printf '{"resource": [{"aws_bedrock_custom_model": {"m": {}}}, {"aws_bedrock_guardrail": {"g": {}}}]}\n' > "${TMP}/json/main.tf.json"
printf '{"resource": \n' > "${TMP}/json/broken.tf.json"
GITHUB_OUTPUT="${TMP}/gh-out" log json "${TMP}/json" --fail
[ "${rc}" -eq 1 ] || fail "tf.json list resource: rc ${rc} $(out json)"
grep -q '::error file=.*main.tf.json,.*aws_bedrock_custom_model.m is declared' "${TMP}/log-json" || fail "tf.json finding: $(out json)"
grep -q '^::warning file=.*broken.tf.json,title=checkov SPK_AI_1::not read' "${TMP}/log-json" || fail "unreadable file warning: $(out json)"
{ grep -qx 'bedrock-resources=1' "${TMP}/gh-out" && grep -qx 'invocation-logging=false' "${TMP}/gh-out"; } || fail "outputs: $(cat "${TMP}/gh-out")"
printf '{"resource": {"aws_bedrock_model_invocation_logging_configuration": {"l": {}}}}\n' > "${TMP}/json/logging.tf.json"
log json2 "${TMP}/json" --fail
[ "${rc}" -eq 0 ] || fail "tf.json logging config: $(out json2)"

echo "== ai-logging.py: scanned names cannot inject workflow commands"
hostile="${TMP}/hostile/a,b:c"$'\n'"::error::pwned"
mkdir -p "${hostile}"
printf '{"resource": {"aws_bedrockagent_agent": {"x\\n::add-mask::y": {}}}}\n' > "${hostile}/main.tf.json"
log hostile "${TMP}/hostile" --fail
[ "${rc}" -eq 1 ] || fail "hostile rc ${rc}"
[ "$(grep -c '^::' "${TMP}/log-hostile")" -eq 1 ] || fail "log has extra workflow commands: $(out hostile)"
{ grep -q 'a%2Cb%3Ac%0A%3A%3Aerror%3A%3Apwned/main.tf.json' "${TMP}/log-hostile" && grep -q 'x%0A::add-mask::y' "${TMP}/log-hostile"; } || fail "not escaped: $(out hostile)"

echo "== ai-logging.py: CloudFormation"
mkdir -p "${TMP}/cfn" && printf '{"Resources": {"A": {"Type": "AWS::Bedrock::Agent", "Properties": {}}}}\n' > "${TMP}/cfn/template.json"
printf 'Description: mentions AWS::Bedrock::Agent in prose only\n' > "${TMP}/cfn/notes.yaml"
log cfn "${TMP}/cfn" --fail
[ "${rc}" -eq 0 ] || fail "cloudformation must not fail"
grep -q '^::notice file=.*template.json,title=checkov SPK_AI_1::Bedrock resources in a CloudFormation template' "${TMP}/log-cfn" || fail "cloudformation notice"
! grep -q 'notes.yaml' "${TMP}/log-cfn" || fail "a bare mention is not a template: $(out cfn)"
mkdir -p "${TMP}/none" && printf 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n' > "${TMP}/none/main.tf"
log none "${TMP}/none" --fail
{ [ "${rc}" -eq 0 ] && grep -q '^ai-logging: 0 Bedrock resource(s)' "${TMP}/log-none"; } || fail "none: $(out none)"

echo "all ai-services checks passed"
