#!/usr/bin/env bash
# shellcheck disable=SC2016  # assertions match literal Markdown backticks
# Checks rollup.py: merge of per-repo inventories, staleness against the
# default branch, unowned rules (tag violations, owner outside the team list),
# the team-list parser, malformed and hostile input, the derived markdown
# registers and the DOT snapshot; and collect.sh against a stub gh (repo list
# failures, missing releases, lookup errors, checksum mismatches).
# Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
SCRIPT="${ROOT}/.github/actions/asset-register/rollup.py"
COLLECT="${ROOT}/.github/actions/asset-register/collect.sh"
FIX="${HERE}/fixtures"
NOW="2026-10-12T06:00:00Z"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

run() {  # <name> <inventories> [args]; sets rc; writes $TMP/<name>/{assets.json,owners.md,unowned.md,data-classes.md,register.dot,summary.md,log,out}
  local name="$1" input="$2"; shift 2
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/stepsummary" \
    python3 -I "${SCRIPT}" --inventories "${input}" --output-dir "${dir}" --now "${NOW}" "$@" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
reg() { jq -r "$2" "${TMP}/$1/assets.json"; }
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }
inv() {  # <dir> <jq filter applied to clean-repo's inventory>; writes <dir>/inventory.json
  mkdir -p "$1"
  jq "$2" "${FIX}/inventories/clean-repo/inventory.json" > "$1/inventory.json"
}

echo "== merge three repos with the team list"
run all "${FIX}/inventories" --org sparkgeo --teams "${FIX}/teams.yml" --stale-days 7
[ "${rc}" -eq 0 ] || fail "all rc ${rc}: $(cat "${TMP}/all/log")"
[ "$(reg all '.counts | "\(.repos) \(.assets) \(.unowned) \(.stale_repos) \(.skipped)"')" = "3 6 2 1 0" ] || fail "counts $(reg all .counts)"
[ "$(reg all '.repos[] | "\(.repo) \(.stack_kind) \(.resources) \(.violations) \(.stale)"' | sort)" = "sparkgeo/clean-repo tofu 1 0 false
sparkgeo/geo-api cdk 2 0 true
sparkgeo/prescient-infra tofu 3 1 false" ] || fail "repo rows: $(reg all '.repos')"
[ "$(reg all '.assets[] | "\(.repo) \(.id)"')" = "sparkgeo/clean-repo google_storage_bucket.lake
sparkgeo/geo-api ApiFunction1A2B
sparkgeo/geo-api AssetsBucket3C4D
sparkgeo/prescient-infra aws_s3_bucket.ingest
sparkgeo/prescient-infra aws_s3_bucket.logs
sparkgeo/prescient-infra module.net.aws_vpc.main" ] || fail "assets order"
[ "$(reg all '.assets[] | select(.id == "aws_s3_bucket.logs") | .unowned_reason')" = "missing project, environment, data-class" ] || fail "violation reason"
[ "$(reg all '.assets[] | select(.id == "ApiFunction1A2B") | .unowned_reason')" = "owner team-unknown is not in the team list" ] || fail "team reason: $(reg all '.assets[] | select(.id == "ApiFunction1A2B") | .unowned_reason')"
[ "$(reg all '.assets[] | select(.id == "AssetsBucket3C4D") | .unowned_reason')" = "null" ] || fail "email owner must pass"
[ "$(reg all .generated_at)" = "${NOW}" ] || fail "generated_at"
[ "$(reg all .stale_days)" = "7" ] || fail "stale_days"
[ "$(reg all .teams_checked)" = "true" ] || fail "teams_checked"
[ "$(output all repo-count)" = "3" ] || fail "repo-count output"
[ "$(output all unowned-count)" = "2" ] || fail "unowned-count output"
[ "$(output all stale-count)" = "1" ] || fail "stale-count output"
[ "$(output all skipped-count)" = "0" ] || fail "skipped-count output"
[ "$(output all teams-checked)" = "true" ] || fail "teams-checked output"
grep -q '^::warning title=asset-register::sparkgeo/geo-api inventory is 22 days old' "${TMP}/all/log" || fail "stale warning: $(cat "${TMP}/all/log")"

echo "== derived registers"
grep -qF '| `team-platform` | prescient | prod | 2 |' "${TMP}/all/owners.md" || fail "owners.md row: $(cat "${TMP}/all/owners.md")"
grep -qF '| `team-platform` | (none) | (none) | 1 |' "${TMP}/all/owners.md" || fail "owners.md untagged row"
grep -qF '| `bob@sparkgeo.com` | geo-api | dev | 1 |' "${TMP}/all/owners.md" || fail "owners.md email row"
[ "$(grep -c '^| sparkgeo/' "${TMP}/all/unowned.md")" = "2" ] || fail "unowned.md rows: $(cat "${TMP}/all/unowned.md")"
grep -qF '| sparkgeo/geo-api | `ApiFunction1A2B` | `team-unknown` | owner team-unknown is not in the team list |' "${TMP}/all/unowned.md" || fail "unowned.md team row"
[ "$(grep -c '^| sparkgeo/' "${TMP}/all/data-classes.md")" = "2" ] || fail "data-classes.md must list confidential and restricted only: $(cat "${TMP}/all/data-classes.md")"
grep -qF '| sparkgeo/prescient-infra | `module.net.aws_vpc.main` | aws_vpc | restricted | `team-platform` |' "${TMP}/all/data-classes.md" || fail "data-classes.md row"
grep -q '^## Asset register: 6 assets across 3 repos, 2 unowned, 1 stale inventory, 0 skipped' "${TMP}/all/summary.md" || fail "summary heading: $(head -2 "${TMP}/all/summary.md")"
grep -qF '| sparkgeo/geo-api | cdk | 2 | 0 | 22 | yes |' "${TMP}/all/summary.md" || fail "summary marks geo-api stale: $(cat "${TMP}/all/summary.md")"
grep -qF '| sparkgeo/clean-repo | tofu | 1 | 0 | 0 |  |' "${TMP}/all/summary.md" || fail "summary leaves clean-repo fresh"
grep -q 'Asset register' "${TMP}/all/stepsummary" || fail "step summary"
diff -u "${FIX}/expected/register.dot" "${TMP}/all/register.dot" || fail "DOT snapshot differs"
( cd "${TMP}/all" && sha256sum -c --quiet SHA256SUMS ) || fail "SHA256SUMS verifies"

echo "== team list parser"
run noteams "${FIX}/inventories"
[ "$(reg noteams .counts.unowned)" = "1" ] || fail "no team file: unowned $(reg noteams .counts.unowned)"
printf 'teams: []  # none yet\n' > "${TMP}/empty.yml"
run emptyteams "${FIX}/inventories" --teams "${TMP}/empty.yml"
[ "${rc}" -eq 0 ] || fail "empty list rc ${rc}"
[ "$(reg emptyteams .counts.unowned)" = "1" ] || fail "empty list accepts any team"
[ "$(output emptyteams teams-checked)" = "false" ] || fail "empty list: teams-checked"
grep -q 'is empty: team-\* owners are not checked' "${TMP}/emptyteams/log" || fail "empty list warning"
grep -q 'team-\* owners were not checked' "${TMP}/emptyteams/summary.md" || fail "empty list in summary"
printf '# flow\nteams: [team-platform, "team-data"]\n' > "${TMP}/flow.yml"
printf 'teams:\n- team-platform\n- '"'team-data'"'  # quoted\nother: x\n' > "${TMP}/block.yml"
for f in flow block; do
  run "teams-${f}" "${FIX}/inventories" --teams "${TMP}/${f}.yml"
  [ "${rc}" -eq 0 ] || fail "${f} list rc ${rc}: $(cat "${TMP}/teams-${f}/log")"
  [ "$(reg "teams-${f}" .counts.unowned)" = "2" ] || fail "${f} list must flag team-unknown"
done
printf 'teams: team-platform\n' > "${TMP}/scalar.yml"
run teams-scalar "${FIX}/inventories" --teams "${TMP}/scalar.yml"
[ "${rc}" -eq 2 ] || fail "scalar teams must be a usage error, rc ${rc}"
printf 'owners:\n  - team-platform\n' > "${TMP}/nokey.yml"
run teams-nokey "${FIX}/inventories" --teams "${TMP}/nokey.yml"
[ "${rc}" -eq 2 ] || fail "missing teams key must be a usage error, rc ${rc}"
run shipped "${FIX}/inventories" --teams "${ROOT}/policies/tags/teams.yml"
[ "${rc}" -eq 0 ] || fail "shipped policies/tags/teams.yml must parse: $(cat "${TMP}/shipped/log")"

echo "== staleness: boundary, default-branch lag, unknown age"
run lag22 "${FIX}/inventories" --stale-days 22
[ "$(reg lag22 .counts.stale_repos)" = "0" ] || fail "22 days with stale-days 22 is fresh"
run lag21 "${FIX}/inventories" --stale-days 21
[ "$(reg lag21 .counts.stale_repos)" = "1" ] || fail "22 days with stale-days 21 is stale"
mkdir -p "${TMP}/head"
cp -r "${FIX}/inventories/geo-api" "${TMP}/head/quiet"
echo "2026-09-19T10:00:00Z" > "${TMP}/head/quiet/head.txt"     # last commit before the inventory: quiet repo
cp -r "${FIX}/inventories/geo-api" "${TMP}/head/behind"
echo "2026-10-01T10:00:00Z" > "${TMP}/head/behind/head.txt"    # 11 days of commits without a new inventory
inv "${TMP}/head/undated" 'del(.generated_at)'
run head "${TMP}/head" --org sparkgeo --stale-days 7
[ "$(reg head '.repos[] | "\(.repo) \(.lag_days) \(.stale)"')" = "sparkgeo/behind 11 true
sparkgeo/quiet 0 false
sparkgeo/undated null true" ] || fail "lag rows: $(reg head .repos)"
grep -q 'sparkgeo/behind inventory is 11 days behind the default branch' "${TMP}/head/log" || fail "lag warning"
grep -q 'sparkgeo/undated inventory is of unknown age' "${TMP}/head/log" || fail "unknown age warning"

echo "== malformed inventories are skipped and counted"
mkdir -p "${TMP}/bad/broken" && echo '{' > "${TMP}/bad/broken/inventory.json"
cp -r "${FIX}/inventories/clean-repo" "${TMP}/bad/"
inv "${TMP}/bad/partial" 'del(.resources[0].tag_violations)'
inv "${TMP}/bad/nullres" '.resources = null'
inv "${TMP}/bad/notdict" '.resources = ["x"]'
echo '{"skipped":[{"repo":"sparkgeo/zeta","reason":"download failed: HTTP 502"}],"org":"sparkgeo","listed":6,"collected":5,"no_release":1}' > "${TMP}/bad/collect.json"
run bad "${TMP}/bad" --org sparkgeo
[ "${rc}" -eq 0 ] || fail "bad rc ${rc}: $(cat "${TMP}/bad/log")"
[ "$(reg bad .counts.repos)" = "1" ] || fail "only clean-repo merges: $(reg bad .counts)"
[ "$(reg bad '.skipped[] | "\(.repo): \(.reason)"')" = "sparkgeo/broken: broken/inventory.json unreadable: Expecting property name enclosed in double quotes: line 2 column 1 (char 2)
sparkgeo/notdict: resources[0] is not an object
sparkgeo/nullres: \`resources\` is not a list
sparkgeo/partial: resources[0].tag_violations is missing or not a list
sparkgeo/zeta: download failed: HTTP 502" ] || fail "skipped: $(reg bad .skipped)"
[ "$(output bad skipped-count)" = "5" ] || fail "skipped-count"
grep -q '^## Asset register: 1 assets across 1 repos, 0 unowned, 0 stale inventories, 5 skipped' "${TMP}/bad/summary.md" || fail "bad summary heading"
grep -qF '6 repositories listed in sparkgeo: 5 inventories collected, 1 without' "${TMP}/bad/summary.md" || fail "collection line"
grep -qF '| sparkgeo/zeta | download failed: HTTP 502 |' "${TMP}/bad/summary.md" || fail "skipped table"

echo "== high value, exposure and KRIs"
run hv "${FIX}/inventories" --teams "${FIX}/teams.yml" --high-value "${FIX}/high-value.json" --easm-findings "${FIX}/easm-findings.json"
[ "${rc}" -eq 0 ] || fail "hv rc ${rc}: $(cat "${TMP}/hv/log")"
[ "$(reg hv '.assets[] | select(.id == "aws_s3_bucket.ingest") | "\(.exposure) \(.high_value) \(.high_value_reason)"')" = "internal true production confidential data" ] || fail "prod confidential is high value"
[ "$(reg hv '.assets[] | select(.id == "module.net.aws_vpc.main") | .high_value_reason')" = "production restricted data" ] || fail "prod restricted"
[ "$(reg hv '.assets[] | select(.id == "ApiFunction1A2B") | "\(.exposure) \(.high_value)"')" = "public false" ] || fail "dev public lambda is not high value (not prod, not client-facing type)"
[ "$(reg hv '.assets[] | select(.id == "AssetsBucket3C4D") | .high_value_reason')" = "listed in the high-value file" ] || fail "forced by the list"
[ "$(reg hv '.assets[] | select(.id == "google_storage_bucket.lake") | "\(.exposure) \(.high_value)"')" = "internal false" ] || fail "exposure defaults to internal"
[ "$(reg hv '.counts | "\(.high_value) \(.unowned_high_value) \(.public)"')" = "5 1 1" ] || fail "hv counts $(reg hv .counts)"
[ "$(reg hv '.high_value_external | length')" = "2" ] || fail "external list carried"
grep -qF "| sparkgeo/prescient-infra | \`aws_s3_bucket.ingest\` | aws_s3_bucket | internal | \`team-platform\` | production confidential data |" "${TMP}/hv/high-value.md" || fail "high-value.md row: $(cat "${TMP}/hv/high-value.md")"
grep -qF "| Billing | billing | **(none)** |" "${TMP}/hv/high-value.md" || fail "external without owner is marked"
kri() { jq -r "$1" "${TMP}/hv/kri.json"; }
[ "$(kri '.indicators.unowned_high_value_assets | "\(.value) \(.threshold) \(.breached)"')" = "1 0 true" ] || fail "unowned high value KRI (the Billing entry has no owner)"
[ "$(kri '.indicators.unknown_internet_facing_assets | "\(.value) \(.threshold) \(.breached)"')" = "5 3 true" ] || fail "unknown assets KRI from the EASM findings"
[ "$(kri '.indicators.unowned_assets | "\(.value) \(.breached)"')" = "2 true" ] || fail "unowned KRI"
[ "$(kri '.indicators.stale_inventories | "\(.value) \(.breached)"')" = "1 true" ] || fail "stale KRI"
[ "$(kri '.indicators.agents_without_owner_or_kill_switch.value')" = "null" ] || fail "agent KRI unset"
[ "$(kri '.breached | join(",")')" = "stale_inventories,unknown_internet_facing_assets,unowned_assets,unowned_high_value_assets" ] || fail "breached list $(kri .breached)"
[ "$(output hv high-value-count)" = "5" ] || fail "high-value-count output"
[ "$(output hv kri-breached)" = "stale_inventories,unknown_internet_facing_assets,unowned_assets,unowned_high_value_assets" ] || fail "kri-breached output"
grep -q '^5 high-value assets (1 without an owner), 1 tagged public. KRIs breached: ' "${TMP}/hv/summary.md" || fail "summary KRI line: $(sed -n 3p "${TMP}/hv/summary.md")"
{ grep -q ' high-value.md$' "${TMP}/hv/SHA256SUMS" && grep -q ' kri.json$' "${TMP}/hv/SHA256SUMS"; } || fail "checksums cover the new files"

echo "== KRIs without EASM findings or a high-value file"
run nohv "${FIX}/inventories" --teams "${FIX}/teams.yml"
[ "$(jq -r '.indicators.unknown_internet_facing_assets | "\(.value) \(.breached) \(.source)"' "${TMP}/nohv/kri.json")" = "null false no EASM findings given" ] || fail "unknown KRI unset without findings"
[ "$(reg nohv '.counts.high_value')" = "2" ] || fail "derived high value only"
[ "$(reg nohv '.high_value_external | length')" = "0" ] || fail "no external list"
[ "$(output nohv kri-breached)" = "stale_inventories,unowned_assets" ] || fail "breached without hv: $(output nohv kri-breached)"

echo "== client-facing rule, derived unowned high-value, owner pending, external team check"
# One repo built from clean-repo's record: each resource varies one condition of high_value_reason.
res() {  # <id> <type> <env> <exposure> <data-class> <owner> [tags_unknown]
  jq -n --arg id "$1" --arg t "$2" --arg e "$3" --arg x "$4" --arg d "$5" --arg o "$6" --argjson u "${7:-false}" \
    '{id: $id, type: $t, name: $id, stack: ".", tags: ({project: "p", environment: $e, exposure: $x, "data-class": $d}
      + (if $o == "" then {} else {owner: $o} end)), tag_violations: [], tags_unknown: $u}'
}
mkdir -p "${TMP}/cf/edge"
jq -n --argjson r "$(jq -s . <(res lb aws_lb prod public internal team-platform) \
  <(res lb_internal aws_lb prod internal internal team-platform) \
  <(res listener aws_lb_listener prod public internal team-platform) \
  <(res api_dev aws_apigatewayv2_api dev public internal team-platform) \
  <(res db aws_db_instance prod internal confidential team-unknown) \
  <(res pending_db aws_db_instance prod internal restricted "" true))" \
  '{repo: "sparkgeo/edge", generated_at: "2026-10-12T00:30:00Z", stack_kind: "tofu", resources: $r}' > "${TMP}/cf/edge/inventory.json"
cat > "${TMP}/cf-hv.json" <<'JSON'
{"resources": [{"repo": "sparkgeo/edge", "id": "db"}, {"repo": "sparkgeo/edge", "id": "typo"}],
 "external": [{"name": "IdP", "owner": "team-platform"}, {"name": "CI", "owner": "team-gone"}, {"name": "Mail", "owner": "ops@sparkgeo.com"}]}
JSON
run cf "${TMP}/cf" --org sparkgeo --teams "${FIX}/teams.yml" --high-value "${TMP}/cf-hv.json"
[ "${rc}" -eq 0 ] || fail "cf rc ${rc}: $(cat "${TMP}/cf/log")"
[ "$(reg cf '[.assets[] | select(.high_value) | "\(.id): \(.high_value_reason)"] | join(", ")')" = "db: listed in the high-value file, lb: production client-facing endpoint, pending_db: production restricted data" ] \
  || fail "client-facing rule, near misses and forced precedence: $(reg cf '[.assets[] | select(.high_value) | .id]')"
[ "$(reg cf '.counts | "\(.high_value) \(.unowned_high_value)"')" = "6 3" ] || fail "cf counts (db team-unknown, pending_db pending, CI team-gone): $(reg cf .counts)"
grep -q 'high-value file lists sparkgeo/edge typo, which no inventory has' "${TMP}/cf/log" || fail "unmatched forced entry warning"
grep -qF '| CI |  | `team-gone` |' "${TMP}/cf/high-value.md" || fail "external row: $(grep CI "${TMP}/cf/high-value.md")"

echo "== all clear: no KRI breached"
mkdir -p "${TMP}/clear" && cp -r "${FIX}/inventories/clean-repo" "${TMP}/clear/"
echo '{"external": [{"name": "IdP", "owner": "team-platform"}]}' > "${TMP}/clear-hv.json"
for n in 3 4; do
  echo "{\"generated_at\": \"2026-10-11T03:30:00Z\", \"counts\": {\"unknown-asset\": ${n}}}" > "${TMP}/easm-${n}.json"
  run "clear${n}" "${TMP}/clear" --org sparkgeo --teams "${FIX}/teams.yml" --high-value "${TMP}/clear-hv.json" --easm-findings "${TMP}/easm-${n}.json"
done
[ "$(output clear3 kri-breached)" = "" ] || fail "nothing breached at the threshold: $(output clear3 kri-breached)"
[ "$(jq -c .breached "${TMP}/clear3/kri.json")" = "[]" ] || fail "kri.json breached list"
grep -q 'No KRI breached\.$' "${TMP}/clear3/summary.md" || fail "all-clear summary line"
[ "$(output clear4 kri-breached)" = "unknown_internet_facing_assets" ] || fail "one over the threshold breaches"

echo "== stale EASM findings still count, flagged"
echo '{"generated_at": "2026-09-01T00:00:00Z", "counts": {"unknown-asset": 1}}' > "${TMP}/easm-old.json"
run easmold "${TMP}/clear" --org sparkgeo --easm-findings "${TMP}/easm-old.json"
grep -q 'EASM findings are 41 days old (stale after 14)' "${TMP}/easmold/log" || fail "stale EASM warning: $(cat "${TMP}/easmold/log")"
[ "$(jq -r '.indicators.unknown_internet_facing_assets | "\(.value) \(.source)"' "${TMP}/easmold/kri.json")" = "1 EASM findings.json counts.unknown-asset, generated 2026-09-01T00:00:00Z (stale)" ] || fail "stale EASM source"

echo "== unusable high-value file or EASM findings fail (exit 2)"
echo '{"resources": [{"id": "x"}]}' > "${TMP}/hv-bad.json"
run hvbad "${FIX}/inventories" --high-value "${TMP}/hv-bad.json"
[ "${rc}" -eq 2 ] || fail "bad high-value rc ${rc}"
grep -q 'high-value list .* unusable' "${TMP}/hvbad/log" || fail "bad high-value message: $(cat "${TMP}/hvbad/log")"
echo '{"external": [{"kind": "billing"}]}' > "${TMP}/hv-noname.json"
run hvnoname "${FIX}/inventories" --high-value "${TMP}/hv-noname.json"
[ "${rc}" -eq 2 ] || fail "external entry without a name rc ${rc}"
for bad in missing notjson list; do
  case "${bad}" in notjson) echo 'not json' > "${TMP}/hv-${bad}.json" ;; list) echo '[]' > "${TMP}/hv-${bad}.json" ;; esac
  run "hv${bad}" "${FIX}/inventories" --high-value "${TMP}/hv-${bad}.json"
  [ "${rc}" -eq 2 ] || fail "high-value ${bad} rc ${rc}: $(cat "${TMP}/hv${bad}/log")"
  grep -q 'high-value list .* unusable' "${TMP}/hv${bad}/log" || fail "high-value ${bad} message"
done
run easmmissing "${FIX}/inventories" --easm-findings "${TMP}/easm-missing.json"
{ [ "${rc}" -eq 2 ] && grep -q 'EASM findings .* unusable' "${TMP}/easmmissing/log"; } || fail "missing EASM file is exit 2"
echo '{"counts": {"unknown-asset": "5"}}' > "${TMP}/easm-bad.json"
run easmbad "${FIX}/inventories" --easm-findings "${TMP}/easm-bad.json"
[ "${rc}" -eq 2 ] || fail "bad EASM rc ${rc}"
grep -q 'EASM findings .* unusable' "${TMP}/easmbad/log" || fail "bad EASM message"
[ "$(jq -r '.indicators.unknown_internet_facing_assets.source' "${TMP}/hv/kri.json")" = "EASM findings.json counts.unknown-asset, generated 2026-10-11T03:30:00Z" ] || fail "EASM source names the scan time"


echo "== empty input: empty register, exit 0"
mkdir -p "${TMP}/none"
run empty "${TMP}/none"
[ "${rc}" -eq 0 ] || fail "empty rc ${rc}: $(cat "${TMP}/empty/log")"
[ "$(reg empty '.counts | "\(.repos) \(.assets)"')" = "0 0" ] || fail "empty counts"
grep -q '^::warning title=asset-register::no inventories found' "${TMP}/empty/log" || fail "empty warning"

echo "== --org: repo comes from the directory; hostile values are escaped"
inv "${TMP}/org/clean-repo" '.repo = "sparkgeo/other\n::error::forged" | .resources[0].tags.owner = "@sparkgeo/everyone|x" | .resources[0].tags["data-class"] = "restricted" | .resources[0].id = "a`b"'
run org "${TMP}/org" --org sparkgeo
[ "$(reg org '.assets[0].repo')" = "sparkgeo/clean-repo" ] || fail "repo must come from the directory"
grep -q '^::warning title=asset-register::sparkgeo/clean-repo: inventory names repo ' "${TMP}/org/log" || fail "repo mismatch warning"
! grep -q '^::error::forged' "${TMP}/org/log" || fail "a newline in repo must not start a workflow command"
grep -qF "| sparkgeo/clean-repo | \`a'b\` | google_storage_bucket | restricted | \`@sparkgeo/everyone\\|x\` |" "${TMP}/org/data-classes.md" || fail "escaped row: $(cat "${TMP}/org/data-classes.md")"

echo "== tags known after apply: pending, not owned"
inv "${TMP}/pending/clean-repo" '.resources[0].tags = {} | .resources[0].tags_unknown = true'
run pending "${TMP}/pending" --org sparkgeo
[ "$(reg pending '.counts | "\(.unowned) \(.owner_pending)"')" = "0 1" ] || fail "pending counts: $(reg pending .counts)"
[ "$(output pending pending-count)" = "1" ] || fail "pending-count output"
grep -q '^## Owner known after apply' "${TMP}/pending/unowned.md" || fail "pending section"

echo "== a failing dot leaves the register intact"
mkdir -p "${TMP}/bin"
printf '#!/bin/sh\necho "dot: crashed" >&2\nexit 3\n' > "${TMP}/bin/dot" && chmod +x "${TMP}/bin/dot"
PATH="${TMP}/bin:${PATH}" run dotfail "${FIX}/inventories" --svg
[ "${rc}" -eq 0 ] || fail "dot failure rc ${rc}: $(cat "${TMP}/dotfail/log")"
[ ! -e "${TMP}/dotfail/register.svg" ] || fail "no SVG after a dot failure"
grep -q 'dot failed; SVG not rendered' "${TMP}/dotfail/log" || fail "dot warning"
[ -s "${TMP}/dotfail/summary.md" ] || fail "summary still written"

echo "== collect.sh against a stub gh"
FAKE="${TMP}/fake"
mkdir -p "${FAKE}/rel" "${TMP}/stub"
cat > "${TMP}/stub/gh" <<'STUB'
#!/usr/bin/env bash
# Minimal gh: repo list, release download, api commits; state under $FAKE.
set -euo pipefail
repo=""; dir=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[i]}" in -R) repo="${args[i+1]}" ;; -D) dir="${args[i+1]}" ;; esac
done
name="${repo#*/}"
case "$1 $2" in
  "repo list") [ ! -e "${FAKE}/list-fail" ] || { echo "HTTP 502: Bad Gateway" >&2; exit 1; }; cat "${FAKE}/repos" ;;
  "release download") r="${FAKE}/rel/${name}"
    [ -d "${r}" ] || { echo "release not found" >&2; exit 1; }
    [ ! -e "${r}/view-error" ] || { echo "HTTP 403: rate limit exceeded" >&2; exit 1; }
    cp "${r}/inventory.json" "${r}/SHA256SUMS" "${dir}/" ;;
  "api repos/"*) n="${2#repos/*/}"; cat "${FAKE}/rel/${n%%/*}/head" ;;
  *) echo "stub gh: unexpected $*" >&2; exit 64 ;;
esac
STUB
chmod +x "${TMP}/stub/gh"
release() {  # <name>; a good release of clean-repo's inventory
  mkdir -p "${FAKE}/rel/$1"
  cp "${FIX}/inventories/clean-repo/inventory.json" "${FAKE}/rel/$1/"
  ( cd "${FAKE}/rel/$1" && sha256sum inventory.json > SHA256SUMS )
}
release good && echo "2026-10-11T00:00:00Z" > "${FAKE}/rel/good/head"
release tampered && echo ' ' >> "${FAKE}/rel/tampered/inventory.json"
release unlisted && echo "0000  other.json" > "${FAKE}/rel/unlisted/SHA256SUMS"
release limited && touch "${FAKE}/rel/limited/view-error"
# Extra lines naming /dev/zero or another file must not block or fail the check: only inventory.json is hashed.
release blocker && printf '%064d  /dev/zero\n%064d  ../../etc/passwd\n' 0 0 >> "${FAKE}/rel/blocker/SHA256SUMS"
release twice && printf '%064d  inventory.json\n' 0 >> "${FAKE}/rel/twice/SHA256SUMS"
printf 'sparkgeo/unlisted\nsparkgeo/good\nsparkgeo/norelease\nsparkgeo/tampered\nsparkgeo/limited\nsparkgeo/blocker\nsparkgeo/twice\n' > "${FAKE}/repos"
collect() {  # <name>; sets rc; output in $TMP/collect-<name>/{inv,log}
  set +e
  FAKE="${FAKE}" PATH="${TMP}/stub:${PATH}" COLLECT_TIMEOUT=10 bash "${COLLECT}" sparkgeo "${TMP}/collect-$1/inv" > "${TMP}/collect-$1.log" 2>&1
  rc=$?
  set -e
}
collect ok
[ "${rc}" -eq 0 ] || fail "collect rc ${rc}: $(cat "${TMP}/collect-ok.log")"
C="${TMP}/collect-ok/inv/collect.json"
[ "$(jq -r '"\(.listed) \(.collected) \(.no_release)"' "${C}")" = "7 2 1" ] || fail "collect counts: $(cat "${C}")"
[ "$(jq -r '.skipped[] | "\(.repo): \(.reason)"' "${C}")" = "sparkgeo/limited: download failed: HTTP 403: rate limit exceeded
sparkgeo/tampered: inventory.json does not match SHA256SUMS
sparkgeo/twice: inventory.json does not match SHA256SUMS
sparkgeo/unlisted: inventory.json does not match SHA256SUMS" ] || fail "collect skipped: $(jq .skipped "${C}")"
[ -f "${TMP}/collect-ok/inv/good/inventory.json" ] || fail "good inventory collected"
[ -f "${TMP}/collect-ok/inv/blocker/inventory.json" ] || fail "extra SHA256SUMS lines must not block or skip the inventory"
[ ! -e "${TMP}/collect-ok/inv/tampered" ] || fail "tampered inventory removed"
[ ! -e "${TMP}/collect-ok/inv/norelease" ] || fail "no directory for a repo without a release"
[ "$(cat "${TMP}/collect-ok/inv/good/head.txt")" = "2026-10-11T00:00:00Z" ] || fail "head.txt"
run collected "${TMP}/collect-ok/inv" --org sparkgeo
[ "$(reg collected '.counts | "\(.repos) \(.skipped)"')" = "2 4" ] || fail "rollup over collect: $(reg collected .counts)"
touch "${FAKE}/list-fail"
collect listfail
[ "${rc}" -ne 0 ] || fail "a failed repo list must fail collect.sh"
grep -q '::error title=asset-register::cannot list the repositories of sparkgeo: HTTP 502' "${TMP}/collect-listfail.log" || fail "list failure error"
rm "${FAKE}/list-fail" && : > "${FAKE}/repos"
collect nolist
[ "${rc}" -ne 0 ] || fail "an empty repo list must fail collect.sh"

echo "all asset-register checks passed"
