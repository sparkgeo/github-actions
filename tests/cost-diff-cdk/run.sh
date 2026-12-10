#!/usr/bin/env bash
# Cost diff for CDK (issue #90): synth.sh on fixtures/app (one plain stack and
# one inside a Stage) must lay out <stack>/plan.json for each template, which
# mkconfig.sh turns into Infracost projects; unsupported.sh must total the
# not-estimated resource types. Infracost itself needs an API key and is not
# run here. Needs node/npx (npm ci of the fixture), jq and bash.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
ACT="${ROOT}/.github/actions/infracost"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }

: > "${WORK}/stacks"
CDK="${CDK_VERSION:-2.1145.0}"
APPDIR=tests/cost-diff-cdk/fixtures/app
# Head is this repo; the base checkout has no app, so this is the new-app path.
mkdir -p "${WORK}/nobase"
mkdir -p "${WORK}/tmp"
TMPDIR="${WORK}/tmp" bash "${ACT}/synth-pair.sh" "${ROOT}" "${WORK}/nobase" "${APPDIR}" node "${CDK}" "--all" "${WORK}/plans" "${WORK}/stacks" infracost-usage.yml > "${WORK}/pair.out"
check "synth-pair: head priced, no base app means a new app" "$(grep -c -e '^head=true$' -e '^base=false$' "${WORK}/pair.out")" "2"
check "synth-pair: a relative usage file is read from the base checkout" "$(grep '^base-usage=' "${WORK}/pair.out")" "base-usage=${WORK}/nobase/infracost-usage.yml"
check "both stacks are listed, the staged one with its stage" "$(sort "${WORK}/stacks" | sed 's/[0-9A-F]\{8\}$//' | tr '\n' ' ')" "Shared Staging-StagingCompute "
staged="$(grep '^Staging-' "${WORK}/stacks")"
check "each template sits under its own stack name" \
  "$(jq -r '[.Resources[].Type] | index("AWS::S3::Bucket") != null' "${WORK}/plans/head/Shared/plan.json")/$(jq -r '[.Resources[].Type] | index("AWS::EC2::Instance") != null' "${WORK}/plans/head/${staged}/plan.json")" "true/true"
check "synth.sh leaves no synth output or log behind" "$(find "${WORK}/tmp" -maxdepth 1 -name 'tmp.*' | wc -l | tr -d ' ')" "0"
bash "${ACT}/mkconfig.sh" "${WORK}/stacks" "${WORK}/plans/head" infracost-usage.yml > "${WORK}/config.yml"
check "mkconfig.sh makes one project per stack" "$(grep -c '^  - path: ".*/plan.json"$' "${WORK}/config.yml")/$(grep -c 'usage_file: "infracost-usage.yml"' "${WORK}/config.yml")" "2/2"

bash "${ACT}/synth-pair.sh" "${WORK}/nobase" "${ROOT}" "${APPDIR}" node "${CDK}" "--all" "${WORK}/plans2" "${WORK}/stacks2" /abs/usage.yml > "${WORK}/pair2.out"
check "synth-pair: no app on the head means nothing to price, with a note" "$(grep -c -e '^head=false$' -e '^note=No CDK app at ' "${WORK}/pair2.out")/$(grep -c '^base=' "${WORK}/pair2.out" || true)" "2/0"
check "synth-pair: an empty usage file stays empty" "$(bash "${ACT}/synth-pair.sh" "${WORK}/nobase" "${ROOT}" "${APPDIR}" node "${CDK}" "--all" "${WORK}/p5" "${WORK}/s5" "" 2>/dev/null | grep '^base-usage=')" "base-usage="
check "synth-pair: an absolute usage file is used as given" "$(grep '^base-usage=' "${WORK}/pair2.out")" "base-usage=/abs/usage.yml"

status=0; bash "${ACT}/synth.sh" "${WORK}/nobase" . node "${CDK}" "--all" "${WORK}/p3" "${WORK}/s3" > "${WORK}/err" 2>&1 || status=$?
check "synth.sh: no cdk.json fails" "${status}/$(grep -c '::error title=infracost::no cdk.json' "${WORK}/err")" "1/1"
status=0; bash "${ACT}/synth.sh" "${ROOT}" "${APPDIR}" ruby "${CDK}" "--all" "${WORK}/p3" "${WORK}/s3" > "${WORK}/err" 2>&1 || status=$?
check "synth.sh: an unknown runtime fails" "${status}/$(grep -c 'runtime must be node or python' "${WORK}/err")" "1/1"
# A copy of the fixture (installed dependencies included) whose app throws at synth.
cp -R "${ROOT}/${APPDIR}" "${WORK}/broken"
echo 'throw new Error("fixture synth failure");' > "${WORK}/broken/app.js"
status=0; bash "${ACT}/synth.sh" "${WORK}/broken" . node "${CDK}" "--all" "${WORK}/p4" "${WORK}/s4" > "${WORK}/err" 2>&1 || status=$?
check "synth.sh: a failing cdk synth fails and shows the synth log" "${status}/$(grep -c 'cdk synth failed' "${WORK}/err")/$(grep -q 'fixture synth failure' "${WORK}/err" && echo log)" "1/1/log"

bash "${ACT}/unsupported.sh" "${HERE}/fixtures/infracost-unsupported.json" > "${WORK}/summary.md"
check "unsupported resource types are totalled across stacks" \
  "$(grep -c -e 'AWS::S3::BucketPolicy. | 3 |$' -e 'AWS::EC2::EIP. | 1 |$' "${WORK}/summary.md")" "2"
echo '{"projects": [{"summary": {}}]}' > "${WORK}/none.json"
check "nothing unsupported says so" "$(bash "${ACT}/unsupported.sh" "${WORK}/none.json" | grep -c '^None:')" "1"

exit "${fail}"
