#!/usr/bin/env bash
# Unit checks for the prowler composite (issue #78): report.py gate counts,
# de-duplication across runs, muted and passed findings, SARIF locations,
# unreadable input; scan.sh input refusals with DRY_RUN=1.
# With CHECK_IMAGE=1 (ci.yml), also pulls the composite's pinned image and
# checks that the default compliance framework and every bedrock_/sagemaker_
# check named in README.md exist in it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="${HERE}/../../.github/actions/prowler/report.py"
F="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== gate"
# Unique failed, unmuted findings: 1 critical, 1 high, 2 medium, 1 low, 1 informational.
for t in critical:1 high:2 medium:4 low:5 none:0; do
  lvl="${t%%:*}" want="${t##*:}"
  : > "${TMP}/out"
  rc=0
  python3 -I "${R}" "${F}/compliance.ocsf.json" "${F}/ai-services.ocsf.json" --fail-on-severity "${lvl}" --output "${TMP}/out" > /dev/null || rc=$?
  grep -qx "blocking-count=${want}" "${TMP}/out" || fail "${lvl}: $(cat "${TMP}/out")"
  grep -qx "fail-count=6" "${TMP}/out" || fail "${lvl}: fail-count $(cat "${TMP}/out")"
  if [ "${want}" -gt 0 ]; then [ "${rc}" = 1 ] || fail "${lvl}: exit ${rc}, want 1"; else [ "${rc}" = 0 ] || fail "${lvl}: exit ${rc}, want 0"; fi
done
if python3 -I "${R}" "${F}/compliance.ocsf.json" --fail-on-severity moderate > /dev/null 2>&1; then fail "alias moderate accepted"; fi
# Unreadable input fails closed with exit 2, not the gate's exit 1.
echo '{"not": "a list"}' > "${TMP}/bad.ocsf.json"
: > "${TMP}/empty.ocsf.json"
head -c 200 "${F}/compliance.ocsf.json" > "${TMP}/cut.ocsf.json"
for f in bad empty cut missing; do
  rc=0; python3 -I "${R}" "${TMP}/${f}.ocsf.json" --fail-on-severity none > /dev/null 2>&1 || rc=$?
  [ "${rc}" = 2 ] || fail "${f} OCSF: exit ${rc}, want 2"
done

echo "== unexpected severity and status"
# MANUAL is not a failure; a severity prowler does not normally emit counts as high.
jq '[.[0] | .status_code = "MANUAL"] + [.[0] | .severity = "Unknown" | .finding_info.uid = "odd-1"]' "${F}/compliance.ocsf.json" > "${TMP}/odd.ocsf.json"
: > "${TMP}/out"
rc=0; python3 -I "${R}" "${TMP}/odd.ocsf.json" --fail-on-severity high --output "${TMP}/out" > /dev/null || rc=$?
grep -qx "blocking-count=1" "${TMP}/out" && grep -qx "fail-count=1" "${TMP}/out" && [ "${rc}" = 1 ] || fail "odd severity: exit ${rc}, $(cat "${TMP}/out")"

echo "== exclude-from"
# The AI fixture repeats one compliance finding; only its own failures stay.
python3 -I "${R}" "${F}/ai-services.ocsf.json" --exclude-from "${F}/compliance.ocsf.json" --fail-on-severity none --ocsf-out "${TMP}/ai-only.json" > /dev/null
python3 -I "${R}" "${F}/ai-services.ocsf.json" --fail-on-severity none --ocsf-out "${TMP}/ai-all.json" > /dev/null
all="$(jq length "${TMP}/ai-all.json")" only="$(jq length "${TMP}/ai-only.json")"
[ "${only}" -ge 1 ] && [ "${only}" -lt "${all}" ] || fail "exclude-from: ${only} of ${all} kept"
jq -e --slurpfile c "${F}/compliance.ocsf.json" '[.[].finding_info.uid] - [$c[0][].finding_info.uid] | length == ('"${only}"')' "${TMP}/ai-only.json" > /dev/null || fail "exclude-from kept a compliance uid"

echo "== scan.sh inputs (DRY_RUN)"
S="${HERE}/../../.github/actions/prowler/scan.sh"
IMG="docker.io/prowlercloud/prowler:1@sha256:$(printf '0%.0s' {1..64})"
scan() { env DRY_RUN=1 GITHUB_OUTPUT=/dev/null PROVIDER=aws COMPLIANCE= SERVICES= REGIONS= OUT="${TMP}/o" NAME=r IMAGE="${IMG}" "$@" "${S}"; }
refuse() { if scan "$@" > /dev/null 2>&1; then fail "scan.sh accepted $*"; fi; }
refuse PROVIDER=gcp
refuse IMAGE=docker.io/prowlercloud/prowler:5.53.0
refuse NAME=-z
refuse NAME='a/b'
refuse COMPLIANCE=cis_7.0_aws SERVICES=bedrock
refuse SERVICES='bedrock,--push-to-cloud'
refuse REGIONS='us-east-1 /etc'
got="$(scan SERVICES=$'bedrock,\nsagemaker' REGIONS=$'us-east-1\n  ca-central-1' | tr '\n' ' ')"
case "${got}" in *"--service bedrock sagemaker --region us-east-1 ca-central-1 "*) ;; *) fail "multi-line values: ${got}" ;; esac
[ ! -e "${TMP}/o" ] || fail "DRY_RUN created the output dir"

echo "== sarif and summary"
python3 -I "${R}" "${F}/compliance.ocsf.json" --fail-on-severity none --sarif "${TMP}/c.sarif" --summary "${TMP}/sum.md" > /dev/null
jq -e '.version == "2.1.0" and (.runs | length) == 1' "${TMP}/c.sarif" > /dev/null || fail "SARIF shape"
jq -e '.runs[0].results | length == 5' "${TMP}/c.sarif" > /dev/null || fail "SARIF results: want 5 (muted and PASS dropped)"
jq -e '.runs[0].tool.driver.rules | length == 4' "${TMP}/c.sarif" > /dev/null || fail "SARIF rules: want 4"
# Same security group id in two regions: two locations, two fingerprints.
jq -e '[.runs[0].results[] | select(.ruleId == "ec2_sg_default_restrict") | .locations[0].physicalLocation.artifactLocation.uri] | unique | length == 2' "${TMP}/c.sarif" > /dev/null || fail "regions collapsed"
jq -e '[.runs[0].results[].partialFingerprints["prowlerFindingUid/v1"]] | unique | length == 5' "${TMP}/c.sarif" > /dev/null || fail "fingerprints not unique"
jq -e 'all(.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri; test("^cloud/aws/111122223333/[a-z0-9-]+/[A-Za-z0-9._-]+$"))' "${TMP}/c.sarif" > /dev/null || fail "unsanitised location"
jq -e '.runs[0].results[] | select(.ruleId == "s3_bucket_public_access") | .level == "error"' "${TMP}/c.sarif" > /dev/null || fail "critical level"
jq -e '.runs[0].tool.driver.rules[] | select(.id == "s3_bucket_public_access") | .properties["security-severity"] == "9.0"' "${TMP}/c.sarif" > /dev/null || fail "security-severity"
grep -q '| critical | 1 |' "${TMP}/sum.md" || fail "summary counts"
grep -q 'cloudtrail insights' "${TMP}/sum.md" || fail "summary checks"

if [ "${CHECK_IMAGE:-0}" = 1 ]; then
  echo "== pinned image: default compliance and README check ids"
  PROWLER_IMAGE="$(sed -n 's/^    default: "\(docker\.io\/prowlercloud\/prowler[^"]*\)"$/\1/p' "${HERE}/../../.github/actions/prowler/action.yml")"
  [ -n "${PROWLER_IMAGE}" ] || fail "no image default in the prowler composite"
  workflow="${HERE}/../../.github/workflows/cspm-scan.yml"
  default="$(grep -A3 '^      compliance:' "${workflow}" | sed -n "s/^ *default: '\(.*\)'$/\1/p")"
  [ -n "${default}" ] || fail "no default compliance in cspm-scan.yml"
  docker run --rm "${PROWLER_IMAGE}" aws --list-checks-json --compliance "${default}" --no-banner > "${TMP}/cis.json" || fail "compliance ${default} not in the image"
  jq -e '.aws | length > 0' "${TMP}/cis.json" > /dev/null || fail "compliance ${default} has no checks"
  docker run --rm "${PROWLER_IMAGE}" aws --list-checks-json --service bedrock sagemaker --no-banner > "${TMP}/ai.json"
  # shellcheck disable=SC2016 # literal backticks
  mapfile -t ids < <(grep -oE '`(bedrock|sagemaker)_[a-z0-9_]+`' "${HERE}/../../README.md" | tr -d '`' | sort -u)
  [ "${#ids[@]}" -gt 0 ] || fail "no bedrock_/sagemaker_ check ids in README.md"
  for id in "${ids[@]}"; do
    jq -e --arg id "${id}" '.aws | index($id)' "${TMP}/ai.json" > /dev/null || fail "README names ${id}, which the pinned prowler lacks"
  done
  echo "${#ids[@]} README check ids found in the image"
fi
echo "OK"
