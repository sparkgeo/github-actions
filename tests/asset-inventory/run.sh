#!/usr/bin/env bash
# shellcheck disable=SC2016  # report assertions match literal Markdown backticks
# Checks inventory.py: OpenTofu plan and CDK template parsers, tag violations,
# the inventory merge, diff against a base inventory, report escaping and caps,
# DOT and Mermaid snapshots, JSON Schema.
# Needs python3 and jq; dot and the jsonschema module are used when present.
# REQUIRE_SCHEMA=1 (CI) fails instead of skipping when jsonschema is missing.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
SCRIPT="${ROOT}/.github/actions/asset-inventory/inventory.py"
SCHEMA="${ROOT}/docs/asset-inventory.schema.json"
FIX="${HERE}/fixtures"
NOW="2026-10-12T00:00:00Z"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
[ -f "${SCHEMA}" ] || fail "missing ${SCHEMA}"

run() {  # <name> <stack> <input> [args]; sets rc; writes $TMP/<name>/{inventory.json,inventory.dot,inventory.mmd,report.md,log,out}
  local name="$1" stack="$2" input="$3"; shift 3
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${SCRIPT}" --stack "${stack}" --input "${input}" --repo sparkgeo/prescient-infra --now "${NOW}" \
      --output "${dir}/inventory.json" --dot "${dir}/inventory.dot" --mermaid "${dir}/inventory.mmd" \
      --report "${dir}/report.md" "$@" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
inv() { jq -r "$2" "${TMP}/$1/inventory.json"; }
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }

echo "== tofu: modules, for_each, count, data sources skipped, untaggable types"
run tofu tofu "${FIX}/tofu"
[ "${rc}" -eq 0 ] || fail "tofu rc ${rc}: $(cat "${TMP}/tofu/log")"
expected="$(cat <<'EOT'
stacks/dev google_storage_bucket.assets google_storage_bucket assets us-central1 -
stacks/prod aws_iam_role.app aws_iam_role app us-west-2 data-class,environment,exposure,owner,project
stacks/prod aws_s3_bucket.ingest aws_s3_bucket ingest us-west-2 -
stacks/prod aws_s3_bucket.logs["a"] aws_s3_bucket logs us-west-2 data-class,environment,exposure,project
stacks/prod aws_s3_bucket.logs["b"] aws_s3_bucket logs us-west-2 data-class,environment,exposure,project
stacks/prod module.net.aws_vpc.main aws_vpc main us-west-2 -
stacks/prod module.net.module.subnets.aws_subnet.private[0] aws_subnet private us-west-2 -
stacks/prod random_id.suffix random_id suffix null -
EOT
)"
actual="$(inv tofu '.resources[] | "\(.stack) \(.id) \(.type) \(.name) \(.region) \(if .tag_violations == [] then "-" else (.tag_violations | sort | join(",")) end)"')"
[ "${actual}" = "${expected}" ] || fail "tofu resources differ:
${actual}"
[ "$(inv tofu '.resources[] | select(.id == "aws_s3_bucket.ingest") | .tags["data-class"]')" = "confidential" ] || fail "tofu tags"
[ "$(inv tofu '.resources[] | select(.id == "google_storage_bucket.assets") | .tags.owner')" = "team-data" ] || fail "google labels read as tags"
[ "$(inv tofu '.resources[] | select(.id == "random_id.suffix") | .taggable')" = "false" ] || fail "random_id must be untaggable"
[ "$(inv tofu '.resources[] | select(.id == "aws_iam_role.app") | .taggable')" = "true" ] || fail "iam role taggable"
[ "$(inv tofu '.resources[0].source | "\(.repo) \(.path) \(.line)"')" = "sparkgeo/prescient-infra null null" ] || fail "tofu source has no positions"
[ "$(inv tofu '.resources[0].account')" = "null" ] || fail "account null without --account"
[ "$(inv tofu '.resources[] | select(.id == "aws_s3_bucket.ingest") | .identifier')" = "prescient-ingest" ] || fail "tofu identifier from bucket"
[ "$(inv tofu '.resources[] | select(.id == "aws_iam_role.app") | .identifier')" = "prescient-app" ] || fail "tofu identifier from name"
[ "$(inv tofu '.resources[] | select(.id == "module.net.aws_vpc.main") | .identifier')" = "null" ] || fail "tofu identifier null when unknown at plan time"
python3 -I - "${HERE}/../../.github/actions/asset-inventory/inventory.py" <<'PY' || fail "identifier_from rules"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("inventory", sys.argv[1])
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)
f = inv.identifier_from
T, C = inv.TOFU_IDENTIFIER_ATTRS, inv.CFN_IDENTIFIER_PROPS
assert f("aws_s3_bucket", {"bucket": "b", "name": "n"}, T) == "b"                # own name first
assert f("aws_s3_bucket", {"bucket": "", "name": "n"}, T) == "n"                 # empty skipped
assert f("aws_eks_node_group", {"cluster_name": "c", "node_group_name": "g"}, T) == "g"  # not the parent's name
assert f("aws_sqs_queue", {"name": 3}, T) is None                                 # non-string skipped
assert f("aws_security_group", {"name": "web"}, T) is None                        # ARN carries a generated id
assert f("AWS::Lambda::Function", {"FunctionName": "fn", "Name": "x"}, C) == "fn"
assert f("AWS::Cognito::UserPool", {"UserPoolName": "pool"}, C) is None
PY
[ "$(inv tofu '.counts | "\(.resources) \(.taggable) \(.violations)"')" = "8 7 3" ] || fail "tofu counts $(inv tofu '.counts')"
[ "$(inv tofu '.stack_kind')" = "tofu" ] || fail "stack_kind"
[ "$(inv tofu '.generated_at')" = "${NOW}" ] || fail "generated_at"
[ "$(inv tofu '.required_tags | join(",")')" = "owner,project,environment,data-class,exposure" ] || fail "required_tags"
[ "$(output tofu resource-count)" = "8" ] || fail "resource-count output"
[ "$(output tofu violation-count)" = "3" ] || fail "violation-count output"
[ "$(output tofu report-path)" = "${TMP}/tofu/report.md" ] || fail "report-path output"
[ "$(grep -c '^::warning title=asset-inventory::' "${TMP}/tofu/log")" = "3" ] || fail "one warning per resource with violations"
grep -qF '| `aws_iam_role.app` | `stacks/prod` | owner, project, environment, data-class, exposure |  |' "${TMP}/tofu/report.md" || fail "violations table row"
grep -q '^<!-- asset-inventory -->' "${TMP}/tofu/report.md" || fail "report marker"
grep -q 'asset-inventory' "${TMP}/tofu/summary" || fail "step summary"

echo "== tofu: --account and --required-tags"
run tofu2 tofu "${FIX}/tofu" --account 123456789012 --required-tags owner
[ "$(inv tofu2 '.resources[0].account')" = "123456789012" ] || fail "account"
[ "$(inv tofu2 '.counts.violations')" = "1" ] || fail "required-tags owner only: $(inv tofu2 '.counts.violations')"

echo "== cdk: templates, cdk path as source, taggable heuristics"
run cdk cdk "${FIX}/cdk/cdk.out"
[ "${rc}" -eq 0 ] || fail "cdk rc ${rc}: $(cat "${TMP}/cdk/log")"
expected="$(cat <<'EOT'
Prod AppRole4D5E6F AWS::IAM::Role true Prod/App/Role/Resource data-class,environment,exposure,owner,project
Prod Events7G8H9I AWS::SNS::Topic true Prod/Events/Resource data-class,exposure,project
Prod EventsPermission AWS::Lambda::Permission false Prod/Events/Permission -
Prod IngestBucket1A2B3C AWS::S3::Bucket true Prod/Ingest/Resource -
EOT
)"
actual="$(inv cdk '.resources[] | "\(.stack) \(.id) \(.type) \(.taggable) \(.source.path) \(if .tag_violations == [] then "-" else (.tag_violations | sort | join(",")) end)"')"
[ "${actual}" = "${expected}" ] || fail "cdk resources differ:
${actual}"
[ "$(inv cdk '.resources[] | select(.id == "Events7G8H9I") | .tags.owner')" = "bob@sparkgeo.com" ] || fail "cdk tags"
[ "$(inv cdk '.resources[] | select(.id == "IngestBucket1A2B3C") | .identifier')" = "prescient-ingest" ] || fail "cdk identifier from BucketName"
[ "$(inv cdk '.resources[] | select(.id == "AppRole4D5E6F") | .identifier')" = "null" ] || fail "cdk identifier null without a *Name property"
[ "$(inv cdk '.counts | "\(.resources) \(.taggable) \(.violations)"')" = "4 3 2" ] || fail "cdk counts $(inv cdk '.counts')"
grep -q '^## Asset inventory: 4 resources, 2 with missing tags' "${TMP}/cdk/report.md" || fail "cdk report heading"
grep -qF '| `AppRole4D5E6F` | `Prod` | owner, project, environment, data-class, exposure |  |' "${TMP}/cdk/report.md" || fail "cdk violations row"
[ "$(output cdk resource-count)/$(output cdk violation-count)/$(output cdk added-count)" = "4/2/0" ] || fail "cdk outputs"

echo "== tofu edge cases: provider alias, region variable, inherited module provider, unknown tags, flat folder"
mkdir -p "${TMP}/edge-in"
cp "${FIX}/tofu-edge/"*.json "${TMP}/edge-in/"
printf '{"planned_values": ' > "${TMP}/edge-in/broken.json"  # truncated plan: warned and skipped
run edge tofu "${TMP}/edge-in"
[ "${rc}" -eq 0 ] || fail "edge rc ${rc}: $(cat "${TMP}/edge/log")"
expected="$(cat <<'EOT'
a aws_s3_bucket.home ca-central-1 - false
a aws_s3_bucket.pending ca-central-1 - true
a aws_s3_bucket.west us-west-2 - false
a aws_sqs_queue.partial ca-central-1 - false
a module.edge.aws_sns_topic.alerts ca-central-1 - false
b aws_s3_bucket.home us-east-1 data-class,environment,exposure,owner,project false
EOT
)"
actual="$(inv edge '.resources[] | "\(.stack) \(.id) \(.region) \(if .tag_violations == [] then "-" else (.tag_violations | sort | join(",")) end) \(.tags_unknown // false)"')"
[ "${actual}" = "${expected}" ] || fail "edge resources differ:
${actual}"
[ "$(inv edge '.resources[] | select(.id == "aws_sqs_queue.partial") | .tags.owner')" = "(known after apply)" ] || fail "unknown tag value counts as present"
[ "$(inv edge '.resources[] | select(.id == "aws_s3_bucket.pending") | .tags["data-class"]')" = "internal" ] || fail "known tags kept when tags_all is unknown"
grep -q '^::warning title=asset-inventory::.*broken.json skipped' "${TMP}/edge/log" || fail "broken plan warning"

echo "== cdk edge cases: tag property per type, map tags, asset folders, unreadable template"
mkdir -p "${TMP}/cdk-edge-in"
cp -r "${FIX}/cdk-edge/cdk.out/." "${TMP}/cdk-edge-in/"
printf '{"Resources": ' > "${TMP}/cdk-edge-in/Broken.template.json"
printf '[1, 2]' > "${TMP}/cdk-edge-in/List.template.json"
run cdkedge cdk "${TMP}/cdk-edge-in"
[ "${rc}" -eq 0 ] || fail "cdk edge rc ${rc}: $(cat "${TMP}/cdkedge/log")"
expected="$(cat <<'EOT'
Nat AWS::EC2::NatGateway true data-class,environment,exposure,owner,project
Param AWS::SSM::Parameter true -
Widget AWS::Example::Widget false -
Zone AWS::Route53::HostedZone true -
EOT
)"
actual="$(inv cdkedge '.resources[] | "\(.id) \(.type) \(.taggable) \(if .tag_violations == [] then "-" else (.tag_violations | sort | join(",")) end)"')"
[ "${actual}" = "${expected}" ] || fail "cdk edge resources differ:
${actual}"
grep -q '^::warning title=asset-inventory::.*Broken.template.json skipped' "${TMP}/cdkedge/log" || fail "broken template warning"
grep -q '^::notice title=asset-inventory::.*AWS::Example::Widget' "${TMP}/cdkedge/log" || fail "untaggable notice"

echo "== inventory: merge earlier inventories, re-check required tags"
mkdir -p "${TMP}/merge-in/tofu" "${TMP}/merge-in/cdk"
cp "${TMP}/tofu/inventory.json" "${TMP}/merge-in/tofu/"
cp "${TMP}/cdk/inventory.json" "${TMP}/merge-in/cdk/"
run merge inventory "${TMP}/merge-in" --required-tags owner
[ "${rc}" -eq 0 ] || fail "merge rc ${rc}: $(cat "${TMP}/merge/log")"
[ "$(inv merge '"\(.stack_kind) \(.counts.resources) \(.counts.violations)"')" = "mixed 12 2" ] || fail "merge: $(inv merge '[.stack_kind, .counts]')"
[ "$(inv merge '.resources[] | select(.id == "Events7G8H9I") | .source.path')" = "Prod/Events/Resource" ] || fail "merge keeps source"
[ "$(inv merge '.resources[] | select(.id == "aws_s3_bucket.ingest") | .identifier')" = "prescient-ingest" ] || fail "merge keeps identifier (drift matches on it)"
cp "${TMP}/tofu/inventory.json" "${TMP}/merge-in/cdk/inventory.json"
run dupe inventory "${TMP}/merge-in"
[ "$(inv dupe '.counts.resources')" = "8" ] || fail "duplicate resources must be dropped"
grep -q '^::warning title=asset-inventory::duplicate resource' "${TMP}/dupe/log" || fail "duplicate warning"

echo "== diff against a base inventory"
run diff tofu "${FIX}/tofu" --diff-base "${FIX}/base-inventory.json"
[ "${rc}" -eq 0 ] || fail "diff rc ${rc}: $(cat "${TMP}/diff/log")"
[ "$(jq -r '[.diff.added[] | "\(.stack):\(.id)"] | join(",")' "${TMP}/diff/inventory.json")" = 'stacks/dev:google_storage_bucket.assets,stacks/prod:aws_s3_bucket.logs["a"],stacks/prod:aws_s3_bucket.logs["b"],stacks/prod:module.net.aws_vpc.main,stacks/prod:module.net.module.subnets.aws_subnet.private[0],stacks/prod:random_id.suffix' ] || fail "diff added: $(jq -c '.diff.added' "${TMP}/diff/inventory.json")"
# stacks/other is not in this plan, so its resources are not reported as removed.
[ "$(jq -r '[.diff.removed[] | "\(.stack):\(.id)"] | join(",")' "${TMP}/diff/inventory.json")" = "stacks/prod:aws_sqs_queue.gone" ] || fail "diff removed: $(jq -c '.diff.removed' "${TMP}/diff/inventory.json")"
expected="$(cat <<'EOT'
stacks/prod aws_s3_bucket.ingest cost-center cc1 null
stacks/prod aws_s3_bucket.ingest environment null prod
stacks/prod aws_s3_bucket.ingest owner team-old team-platform
EOT
)"
[ "$(jq -r '.diff.retagged[] | "\(.stack) \(.id) \(.key) \(.before) \(.after)"' "${TMP}/diff/inventory.json")" = "${expected}" ] || fail "diff retagged: $(jq -c '.diff.retagged' "${TMP}/diff/inventory.json")"
grep -q '^## Asset inventory: 8 resources, 3 with missing tags' "${TMP}/diff/report.md" || fail "report heading: $(head -3 "${TMP}/diff/report.md")"
grep -qF '| `stacks/prod:aws_s3_bucket.ingest` | `owner` | `team-old` | **`team-platform`** |' "${TMP}/diff/report.md" || fail "owner change must be bold in the report"
grep -qF '| `stacks/prod:aws_s3_bucket.ingest` | `cost-center` | `cc1` |  |' "${TMP}/diff/report.md" || fail "dropped tag row"
grep -qF -- '- `stacks/prod:aws_sqs_queue.gone`' "${TMP}/diff/report.md" || fail "removed in report"
run nobase tofu "${FIX}/tofu" --diff-base "${TMP}/missing.json"
[ "${rc}" -eq 0 ] || fail "missing diff base rc ${rc}"
[ "$(inv nobase 'has("diff")')" = "false" ] || fail "no diff without a readable base"
grep -q '^::warning title=asset-inventory::.*missing.json skipped' "${TMP}/nobase/log" || fail "missing base warning"

echo "== report: hostile tag values are escaped"
mkdir -p "${TMP}/hostile-in"
jq -n '{generated_at: "x", repo: "r", stack_kind: "tofu", required_tags: ["owner"], counts: {}, resources: [
  {id: "aws_s3_bucket.a", type: "aws_s3_bucket", name: "a\"b", stack: ".", account: null, region: null, taggable: true,
   tags: {owner: "evil\"]\n```\n@sparkgeo/everyone|x`y", project: "p<q>", environment: "e", "data-class": "top secret"},
   tag_violations: [], source: {repo: "r", path: null, line: null}},
  {id: "aws_s3_bucket.b", type: "aws_s3_bucket", name: "b", stack: ".", account: null, region: null, taggable: true,
   tags: {}, tag_violations: [], source: {repo: "r", path: null, line: null}}]}' > "${TMP}/hostile-in/inventory.json"
run hostile inventory "${TMP}/hostile-in" --required-tags owner
[ "${rc}" -eq 0 ] || fail "hostile rc ${rc}: $(cat "${TMP}/hostile/log")"
[ "$(grep -c '^```' "${TMP}/hostile/report.md")" = "2" ] || fail "a tag value must not open or close a fence"
grep -qF ':::unclassified' "${TMP}/hostile/inventory.mmd" || fail "unknown data-class maps to unclassified"
! grep -q ':::top' "${TMP}/hostile/inventory.mmd" || fail "raw data-class used as a Mermaid class"
grep -qF '["owner: evil#quot;] '"'''"' @sparkgeo/everyone|x'"'"'y"]' "${TMP}/hostile/inventory.mmd" || fail "Mermaid label escaping: $(grep owner: "${TMP}/hostile/inventory.mmd")"
grep -qF '["aws_s3_bucket<br/>a#quot;b"]' "${TMP}/hostile/inventory.mmd" || fail "Mermaid node label escaping"
grep -qF '["project: p#lt;q#gt;"]' "${TMP}/hostile/inventory.mmd" || fail "Mermaid angle brackets"
# Owner of the violating resource is empty; the escaped owner shows in no table, so check the cell helper on the stack table.
run hostile2 inventory "${TMP}/hostile-in" --required-tags owner,project,environment,data-class,cost-center
grep -qF '| `aws_s3_bucket.a` | `.` | cost-center | `evil"] '"'''"' @sparkgeo/everyone\|x'"'"'y` |' "${TMP}/hostile2/report.md" || fail "owner cell escaping: $(grep aws_s3_bucket.a "${TMP}/hostile2/report.md")"

echo "== report and annotations are capped"
python3 -I - "${TMP}/many-in" <<'PY'
import json, os, sys
os.makedirs(sys.argv[1])
res = [{"id": f"aws_s3_bucket.b{i:03d}", "type": "aws_s3_bucket", "name": f"b{i:03d}", "stack": "s" * 40, "account": None,
        "region": None, "taggable": True, "tags": {}, "tag_violations": [], "source": {"repo": "r", "path": None, "line": None}}
       for i in range(2000)]
json.dump({"generated_at": "x", "repo": "r", "stack_kind": "tofu", "required_tags": [], "counts": {}, "resources": res},
          open(f"{sys.argv[1]}/inventory.json", "w"))
PY
run many inventory "${TMP}/many-in"
[ "${rc}" -eq 0 ] || fail "many rc ${rc}"
[ "$(grep -c '^::warning title=asset-inventory::' "${TMP}/many/log")" = "11" ] || fail "annotations capped at 10 plus one"
grep -q '^\.\.\. and 1950 more resources' "${TMP}/many/report.md" || fail "violations table capped"
[ "$(wc -c < "${TMP}/many/report.md")" -lt 65536 ] || fail "report over the comment limit"

echo "== a failing dot is a warning, not a failed run"
mkdir -p "${TMP}/bin" "${TMP}/svgfail"
printf '#!/bin/sh\necho boom >&2\nexit 1\n' > "${TMP}/bin/dot"
chmod +x "${TMP}/bin/dot"
PATH="${TMP}/bin:${PATH}" run svgfail tofu "${FIX}/tofu" --svg "${TMP}/svgfail/inventory.svg"
[ "${rc}" -eq 0 ] || fail "svg failure rc ${rc}: $(cat "${TMP}/svgfail/log")"
[ ! -e "${TMP}/svgfail/inventory.svg" ] || fail "no partial SVG"
grep -q '^::warning title=asset-inventory::dot failed; SVG not rendered: boom' "${TMP}/svgfail/log" || fail "dot failure warning"
[ -s "${TMP}/svgfail/report.md" ] || fail "report still written"
[ "$(output diff added-count)" = "6" ] || fail "added-count output"

echo "== snapshots: DOT and Mermaid"
diff -u "${FIX}/expected/inventory.dot" "${TMP}/tofu/inventory.dot" || fail "DOT snapshot differs"
diff -u "${FIX}/expected/inventory.mmd" "${TMP}/tofu/inventory.mmd" || fail "Mermaid snapshot differs"
grep -q '```mermaid' "${TMP}/tofu/report.md" || fail "report embeds mermaid under the threshold"
run small tofu "${FIX}/tofu" --mermaid-max-nodes 3
! grep -q '```mermaid' "${TMP}/small/report.md" || fail "report must not embed mermaid above the threshold"
grep -q 'inventory.svg' "${TMP}/small/report.md" || fail "report points at the SVG when too large"
if command -v dot >/dev/null; then
  run svg tofu "${FIX}/tofu" --svg "${TMP}/svg/inventory.svg"
  grep -q '<svg' "${TMP}/svg/inventory.svg" || fail "svg render"
else
  echo "dot not installed; svg render skipped"
fi

echo "== schema"
# -P, not -I: the jsonschema module may be a --user install.
if python3 -P -c 'import jsonschema' 2>/dev/null; then
  python3 -P - "${SCHEMA}" "${TMP}"/{tofu,cdk,diff,edge,cdkedge,merge,hostile}/inventory.json <<'PY' || fail "schema check"
import json, sys
from jsonschema import Draft202012Validator
validator = Draft202012Validator(json.load(open(sys.argv[1])))
bad = 0
for path in sys.argv[2:]:
    for err in validator.iter_errors(json.load(open(path))):
        bad += 1
        print(f"{path}: {'/'.join(map(str, err.absolute_path))}: {err.message}")
sys.exit(1 if bad else 0)
PY
elif [ "${REQUIRE_SCHEMA:-0}" = "1" ]; then
  fail "jsonschema module not installed (REQUIRE_SCHEMA=1)"
else
  echo "jsonschema module not installed; schema check skipped (CI installs it)"
fi

echo "== usage errors exit 2"
run badstack pulumi "${FIX}/tofu"
[ "${rc}" -eq 2 ] || fail "bad stack rc ${rc}"
run noinput tofu "${TMP}/nope"
[ "${rc}" -eq 2 ] || fail "missing input rc ${rc}"
mkdir -p "${TMP}/empty"
run empty tofu "${TMP}/empty"
[ "${rc}" -eq 0 ] || fail "empty input rc ${rc}: $(cat "${TMP}/empty/log")"
[ "$(inv empty '.counts.resources')" = "0" ] || fail "empty inventory"
grep -q '^::warning title=asset-inventory::no plan' "${TMP}/empty/log" || fail "empty warning"

echo "all asset-inventory checks passed"
