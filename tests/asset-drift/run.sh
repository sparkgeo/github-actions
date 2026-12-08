#!/usr/bin/env bash
# Checks drift.py against recorded aws_tagging_resource rows and a register:
# untagged, unmanaged, orphaned and unmatchable sets, service-aware matching
# (same name in two services, log groups, load balancers, a name declared in
# two repos), account scoping, caps, escaping, bad input. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${HERE}/../../.github/actions/asset-drift/drift.py"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

run() {  # <name> [args]; sets rc; writes $TMP/<name>/{drift.json,report.md,log,out}
  local name="$1"; shift
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${SCRIPT}" --live "${FIX}/live.json" --register "${FIX}/assets.json" \
      --output "${dir}/drift.json" --report "${dir}/report.md" "$@" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
d() { jq -r "$2" "${TMP}/$1/drift.json"; }
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }

echo "== account 123456789012: untagged, unmanaged, orphaned, unmatchable"
run acct --account 123456789012
[ "${rc}" -eq 0 ] || fail "acct rc ${rc}: $(cat "${TMP}/acct/log")"
[ "$(d acct '.account')" = "123456789012" ] || fail "account recorded"
[ "$(d acct '.counts | "\(.live) \(.untagged) \(.unmanaged) \(.orphaned) \(.unmatchable) \(.managed)"')" = "9 3 3 1 4 6" ] || fail "counts $(d acct .counts)"
[ "$(d acct '.untagged[] | "\(.arn) \(.missing | join(","))"')" = "arn:aws:lambda:us-west-2:123456789012:function:legacy-cron owner,project,environment,data-class,exposure
arn:aws:lambda:us-west-2:123456789012:function:prescient-ingest owner
arn:aws:s3:::prescient-logs-a project,environment,data-class,exposure" ] || fail "untagged (an empty owner value counts as missing): $(d acct '.untagged')"
# The function shares its name with a declared bucket: a different service, so unmanaged.
[ "$(d acct '.unmanaged[].arn')" = "arn:aws:ec2:us-west-2:123456789012:vpc/vpc-0abc123
arn:aws:lambda:us-west-2:123456789012:function:legacy-cron
arn:aws:lambda:us-west-2:123456789012:function:prescient-ingest" ] || fail "unmanaged: $(d acct '.unmanaged')"
[ "$(d acct '.orphaned[] | "\(.repo) \(.id) \(.identifier)"')" = "sparkgeo/prescient-infra aws_sqs_queue.gone prescient-events" ] || fail "orphaned: $(d acct '.orphaned')"
[ "$(d acct '.unmatchable[] | "\(.id): \(.reason)"')" = "aws_route53_record.www: never tagged: the tagging API does not list it
aws_sns_topic.ghost: no account in its inventory
aws_sqs_queue.notags: never tagged: the tagging API does not list it
module.net.aws_vpc.main: no stated identifier (generated at apply time)" ] || fail "unmatchable: $(d acct '.unmatchable')"
[ "$(d acct '.managed[] | "\(.arn) \([.records[] | "\(.repo):\(.id)"] | join(","))"')" = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/prescient-alb/50dc6c495c0c9188 sparkgeo/prescient-infra:aws_lb.main
arn:aws:iam::123456789012:role/prescient-app sparkgeo/prescient-infra:aws_iam_role.app
arn:aws:logs:us-west-2:123456789012:log-group:/aws/lambda/legacy-cron sparkgeo/prescient-infra:aws_cloudwatch_log_group.cron
arn:aws:s3:::prescient-ingest sparkgeo/prescient-infra:aws_s3_bucket.ingest
arn:aws:s3:::prescient-logs-a sparkgeo/prescient-infra:aws_s3_bucket.logs[\"a\"]
arn:aws:s3:::shared-bucket sparkgeo/other-infra:aws_s3_bucket.shared,sparkgeo/prescient-infra:aws_s3_bucket.shared" ] || fail "managed: $(d acct '.managed')"
[ "$(output acct untagged-count)" = "3" ] || fail "untagged-count output"
[ "$(output acct unmanaged-count)" = "3" ] || fail "unmanaged-count output"
[ "$(output acct orphaned-count)" = "1" ] || fail "orphaned-count output"
[ "$(output acct report-path)" = "${TMP}/acct/report.md" ] || fail "report-path output"
grep -q '^<!-- asset-drift -->' "${TMP}/acct/report.md" || fail "report marker"
grep -q '^## Asset drift, account 123456789012: 9 live resources, 3 untagged, 3 unmanaged, 1 orphaned' "${TMP}/acct/report.md" || fail "report heading: $(head -2 "${TMP}/acct/report.md")"
grep -qF 'arn:aws:lambda:us-west-2:123456789012:function:legacy-cron' "${TMP}/acct/report.md" || fail "report lists the unmanaged function"
grep -qF 'aws_sqs_queue.gone' "${TMP}/acct/report.md" || fail "report lists the orphan"
grep -qF 'never-tagged resources are not counted' "${TMP}/acct/report.md" || fail "report states the tagging API limit"
grep -q 'Asset drift' "${TMP}/acct/summary" || fail "step summary"
[ "$(grep -c '^::warning title=asset-drift::' "${TMP}/acct/log")" = "7" ] || fail "one warning per untagged, unmanaged and orphaned finding: $(grep -c '^::warning' "${TMP}/acct/log")"
grep -qF '999999999999' "${TMP}/acct/drift.json" && fail "another account's row leaked into the account run"

echo "== no account filter: every live row, account-less records can be orphaned"
run all
[ "${rc}" -eq 0 ] || fail "all rc ${rc}"
[ "$(d all '.counts | "\(.live) \(.orphaned) \(.unmatchable)"')" = "11 3 3" ] || fail "all counts $(d all .counts)"
[ "$(d all '[.orphaned[].id] | join(",")')" = "aws_s3_bucket.elsewhere,aws_sns_topic.ghost,aws_sqs_queue.gone" ] || fail "all orphaned $(d all '.orphaned')"

echo "== required-tags owner only"
run owner --account 123456789012 --required-tags owner
[ "$(d owner '.counts.untagged')" = "2" ] || fail "owner-only untagged $(d owner '.counts.untagged')"

echo "== caps: annotations at 10 plus one line, report lists at 50"
python3 - "${TMP}/many.json" <<'PY'
import json, sys
rows = [{"arn": f"arn:aws:s3:::stray-{i:03d}", "region": "us-west-2", "account_id": "123456789012", "tags": {}} for i in range(120)]
json.dump({"rows": rows}, open(sys.argv[1], "w"))
PY
mkdir -p "${TMP}/many"
python3 -I "${SCRIPT}" --live "${TMP}/many.json" --register "${FIX}/assets.json" --account 123456789012 \
  --output "${TMP}/many/drift.json" --report "${TMP}/many/report.md" > "${TMP}/many/log"
[ "$(grep -c '^::warning title=asset-drift::untagged ' "${TMP}/many/log")" = "10" ] || fail "untagged annotations capped at 10"
grep -qF '::warning title=asset-drift::110 more untagged' "${TMP}/many/log" || fail "overflow annotation"
[ "$(grep -c '^| `arn:aws:s3:::stray-' "${TMP}/many/report.md")" = "100" ] || fail "50 rows each in untagged and unmanaged: $(grep -c 'stray-' "${TMP}/many/report.md")"
grep -qF '70 more in drift.json.' "${TMP}/many/report.md" || fail "report overflow line"
[ "$(jq '.untagged | length' "${TMP}/many/drift.json")" = "120" ] || fail "drift.json keeps every row"

echo "== hostile live values are escaped; string tags and a bare row list are read"
python3 - "${TMP}/hostile.json" <<'PY'
import json, sys
rows = [{"arn": "arn:aws:s3:::evil\n::error::forged", "region": "us-west-2", "account_id": "123456789012",
         "tags": json.dumps({"owner": "x | y `z`\nnext"})}]
json.dump(rows, open(sys.argv[1], "w"))
PY
mkdir -p "${TMP}/hostile"
python3 -I "${SCRIPT}" --live "${TMP}/hostile.json" --register "${FIX}/assets.json" --account 123456789012 \
  --output "${TMP}/hostile/drift.json" --report "${TMP}/hostile/report.md" > "${TMP}/hostile/log"
grep -q '^::error' "${TMP}/hostile/log" && fail "forged workflow command"
grep -qF 'evil%0A::error::forged' "${TMP}/hostile/log" || fail "newline escaped in the annotation"
grep -qF '`x \| y '"'"'z'"'"' next`' "${TMP}/hostile/report.md" || fail "owner cell escaped: $(grep 'evil' "${TMP}/hostile/report.md")"

echo "== a register without identifiers warns"
jq '.assets |= map(.identifier = null)' "${FIX}/assets.json" > "${TMP}/noid.json"
python3 -I "${SCRIPT}" --live "${FIX}/live.json" --register "${TMP}/noid.json" --account 123456789012 \
  --output "${TMP}/noid.out" --report "${TMP}/noid.md" > "${TMP}/noid.log"
grep -qF 'no register record has an identifier' "${TMP}/noid.log" || fail "no-identifier warning"

echo "== usage errors exit 2"
set +e
python3 -I "${SCRIPT}" --live "${TMP}/missing.json" --register "${FIX}/assets.json" --output "${TMP}/x.json" --report "${TMP}/x.md" > "${TMP}/err.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 2 ] || fail "missing live rc ${rc}"
grep -q '^::error title=asset-drift::' "${TMP}/err.log" || fail "usage annotation"

bad() {  # <name> <live content>: drift.py must refuse with rc 2
  printf '%s' "$2" > "${TMP}/$1.json"
  set +e
  python3 -I "${SCRIPT}" --live "${TMP}/$1.json" --register "${FIX}/assets.json" --account 123456789012 \
    --output "${TMP}/x.json" --report "${TMP}/x.md" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
  [ "${rc}" -eq 2 ] || fail "$1 rc ${rc}: $(cat "${TMP}/$1.log")"
  grep -q '^::error title=asset-drift::' "${TMP}/$1.log" || fail "$1 annotation"
}
bad empty-rows '{"rows": []}'
bad other-account '{"rows": [{"arn": "arn:aws:s3:::x", "account_id": "999999999999", "tags": {}}]}'
bad not-json '{"rows": ['
bad no-arn '{"rows": [{"name": "x"}]}'

echo "all asset-drift checks passed"
