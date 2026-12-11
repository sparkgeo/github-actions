#!/usr/bin/env bash
# shellcheck disable=SC2016  # backticks in expected messages are literal markdown
# Checks gate.py against sample Infracost JSON: USD and percent caps, decreases,
# a zero base, the usage-file warning, outputs and exit codes. Needs python3.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${HERE}/../../.github/actions/infracost/gate.py"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

run() {  # <name> <json> [args]; sets rc; writes $TMP/<name>/{log,out,summary,snippet.md}
  local name="$1" file="$2"; shift 2
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${SCRIPT}" --json "${file}" --snippet "${dir}/snippet.md" "$@" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }

echo "== comment-only: both caps zero"
run none "${FIX}/increase.json"
[ "${rc}" -eq 0 ] || fail "none rc ${rc}: $(cat "${TMP}/none/log")"
[ "$(output none monthly-diff)" = "150.00" ] || fail "monthly-diff $(output none monthly-diff)"
[ "$(output none monthly-total)" = "1150.00" ] || fail "monthly-total"
[ "$(output none percent-change)" = "15.0" ] || fail "percent-change $(output none percent-change)"
[ "$(output none gate)" = "comment-only" ] || fail "gate $(output none gate)"
[ "$(output none threshold)" = "none" ] || fail "threshold"
grep -qF "Cost gate: comment-only (no threshold set); monthly change +\$150.00 (+15.0%), new total \$1,150.00/month." "${TMP}/none/snippet.md" || fail "snippet: $(cat "${TMP}/none/snippet.md")"
grep -q '^::warning title=infracost::3 usage-based resources' "${TMP}/none/log" || fail "usage warning: $(cat "${TMP}/none/log")"
grep -qF 'infracost-usage.yml' "${TMP}/none/snippet.md" || fail "snippet carries the usage warning"
grep -q 'Cost gate' "${TMP}/none/summary" || fail "step summary"

echo "== USD cap"
run usd-fail "${FIX}/increase.json" --max-monthly-increase 100
[ "${rc}" -eq 1 ] || fail "usd-fail rc ${rc}"
[ "$(output usd-fail gate)" = "failed" ] || fail "usd-fail gate"
grep -q "^::error title=infracost::monthly increase \$150.00 exceeds the \$100.00 cap" "${TMP}/usd-fail/log" || fail "usd-fail error: $(cat "${TMP}/usd-fail/log")"
grep -qF "threshold applied: max monthly increase \$100.00 (exceeded)" "${TMP}/usd-fail/snippet.md" || fail "usd-fail snippet: $(cat "${TMP}/usd-fail/snippet.md")"
run usd-pass "${FIX}/increase.json" --max-monthly-increase 200
[ "${rc}" -eq 0 ] || fail "usd-pass rc ${rc}"
[ "$(output usd-pass gate)" = "passed" ] || fail "usd-pass gate"
grep -qF "threshold applied: max monthly increase \$200.00 (within)" "${TMP}/usd-pass/snippet.md" || fail "usd-pass snippet"

echo "== percent cap"
run pct-fail "${FIX}/increase.json" --max-percent-increase 10
[ "${rc}" -eq 1 ] || fail "pct-fail rc ${rc}"
grep -q '^::error title=infracost::monthly increase of 15.0%25 exceeds the 10%25 cap' "${TMP}/pct-fail/log" || fail "pct-fail error: $(cat "${TMP}/pct-fail/log")"
run pct-pass "${FIX}/increase.json" --max-percent-increase 20
[ "${rc}" -eq 0 ] || fail "pct-pass rc ${rc}"
[ "$(output pct-pass gate)" = "passed" ] || fail "pct-pass gate"
run both "${FIX}/increase.json" --max-monthly-increase 200 --max-percent-increase 10
[ "${rc}" -eq 1 ] || fail "both: percent cap must still fail"
grep -qF "max monthly increase \$200.00 (within), max percent increase 10% (exceeded)" "${TMP}/both/snippet.md" || fail "both snippet: $(cat "${TMP}/both/snippet.md")"

echo "== cap boundaries: equal passes, just over fails"
run usd-eq "${FIX}/increase.json" --max-monthly-increase 150
[ "${rc}" -eq 0 ] || fail "usd-eq rc ${rc}"
grep -qF "max monthly increase \$150.00 (within)" "${TMP}/usd-eq/snippet.md" || fail "usd-eq snippet"
run usd-over "${FIX}/increase.json" --max-monthly-increase 149.99
[ "${rc}" -eq 1 ] || fail "usd-over rc ${rc}"
run pct-eq "${FIX}/increase.json" --max-percent-increase 15
[ "${rc}" -eq 0 ] || fail "pct-eq rc ${rc}"
run pct-over "${FIX}/increase.json" --max-percent-increase 14.9
[ "${rc}" -eq 1 ] || fail "pct-over rc ${rc}"

printf '{"totalMonthlyCost":"1100.004","pastTotalMonthlyCost":"1000","diffTotalMonthlyCost":"100.004","projects":[{"name":"empty","metadata":{"errors":[{"code":106,"message":"no IaC"}]}}]}' > "${TMP}/sub-cent.json"
run sub-cent "${TMP}/sub-cent.json" --max-monthly-increase 100 --max-percent-increase 10
[ "${rc}" -eq 0 ] || fail "sub-cent: compared as \$100.00 and 10.0%, the values shown: rc ${rc}: $(cat "${TMP}/sub-cent/log")"

echo "== decreases never fail"
run dec "${FIX}/decrease.json" --max-monthly-increase 1 --max-percent-increase 1
[ "${rc}" -eq 0 ] || fail "decrease rc ${rc}"
[ "$(output dec monthly-diff)" = "-200.00" ] || fail "decrease diff"
grep -qF "monthly change -\$200.00 (-20.0%)" "${TMP}/dec/snippet.md" || fail "decrease snippet: $(cat "${TMP}/dec/snippet.md")"

echo "== zero base"
run zero-pct "${FIX}/zero-base.json" --max-percent-increase 10
[ "${rc}" -eq 1 ] || fail "zero-base percent must count as exceeded"
[ "$(output zero-pct percent-change)" = "n/a" ] || fail "zero-base percent-change $(output zero-pct percent-change)"
run zero-usd "${FIX}/zero-base.json" --max-monthly-increase 100
[ "${rc}" -eq 0 ] || fail "zero-base usd rc ${rc}"
[ "$(output zero-usd gate)" = "passed" ] || fail "zero-usd gate"
run flat "${FIX}/no-change.json" --max-monthly-increase 1 --max-percent-increase 1
[ "${rc}" -eq 0 ] || fail "no change rc ${rc}"
[ "$(output flat gate)" = "passed" ] || fail "flat gate"

echo "== usage file"
run usage-ok "${FIX}/increase.json" --usage-file "${FIX}/infracost-usage.yml"
{ [ "${rc}" -eq 0 ] && grep -q '^Cost gate:' "${TMP}/usage-ok/log"; } || fail "usage-ok rc ${rc}: $(cat "${TMP}/usage-ok/log")"
! grep -q '^::warning' "${TMP}/usage-ok/log" || fail "usage file present must not warn"
! grep -qF 'usage-based' "${TMP}/usage-ok/snippet.md" || fail "usage-ok snippet must not carry the warning"
run usage-missing "${FIX}/increase.json" --usage-file "${TMP}/nope.yml"
grep -q '^::warning title=infracost::usage file `.*nope.yml` not found' "${TMP}/usage-missing/log" || fail "missing usage file warning: $(cat "${TMP}/usage-missing/log")"
run usage-none "${FIX}/no-change.json"
{ [ "${rc}" -eq 0 ] && grep -q '^Cost gate:' "${TMP}/usage-none/log"; } || fail "usage-none rc ${rc}: $(cat "${TMP}/usage-none/log")"
! grep -q '^::warning' "${TMP}/usage-none/log" || fail "no usage-based resources must not warn"

echo "== a \$0 base with no change passes the percent cap"
printf '{"totalMonthlyCost":"0","pastTotalMonthlyCost":"0","diffTotalMonthlyCost":"0"}' > "${TMP}/zero-flat.json"
run zero-flat "${TMP}/zero-flat.json" --max-percent-increase 10
[ "${rc}" -eq 0 ] || fail "zero-flat rc ${rc}"
printf '{"totalMonthlyCost":"40","pastTotalMonthlyCost":null,"diffTotalMonthlyCost":"40"}' > "${TMP}/null-base.json"
run null-base "${TMP}/null-base.json" --max-percent-increase 10
[ "${rc}" -eq 1 ] || fail "null past base counts as \$0: rc ${rc}"

echo "== empty thresholds are 0 (comment-only)"
run empty "${FIX}/increase.json" --max-monthly-increase "" --max-percent-increase ""
{ [ "${rc}" -eq 0 ] && [ "$(output empty gate)" = "comment-only" ]; } || fail "empty thresholds rc ${rc}: $(cat "${TMP}/empty/log")"

echo "== the gate cannot decide: exit 2 with one annotation, never a pass"
bad() {  # <name> <expected error text> <json file> [args]
  local name="$1" want="$2"; shift 2
  run "${name}" "$@"
  [ "${rc}" -eq 2 ] || fail "${name} rc ${rc}: $(cat "${TMP}/${name}/log")"
  grep -qF "::error title=infracost::${want}" "${TMP}/${name}/log" || fail "${name} error: $(cat "${TMP}/${name}/log")"
  [ ! -s "${TMP}/${name}/out" ] || fail "${name} must write no outputs"
}
bad missing "Infracost JSON ${TMP}/nope.json not found" "${TMP}/nope.json"
printf '{' > "${TMP}/truncated.json"
bad truncated "cannot read ${TMP}/truncated.json" "${TMP}/truncated.json"
: > "${TMP}/empty.json"
bad empty-file "cannot read ${TMP}/empty.json" "${TMP}/empty.json"
printf '[]' > "${TMP}/list.json"
bad list "${TMP}/list.json is not an Infracost JSON object" "${TMP}/list.json"
printf '{"totalMonthlyCost":"10","pastTotalMonthlyCost":"0","diffTotalMonthlyCost":null}' > "${TMP}/null-diff.json"
bad null-diff "diffTotalMonthlyCost is null, not a number" "${TMP}/null-diff.json" --max-monthly-increase 1
printf '{"totalMonthlyCost":"10","pastTotalMonthlyCost":"0"}' > "${TMP}/no-diff.json"
bad no-diff "diffTotalMonthlyCost is null, not a number" "${TMP}/no-diff.json"
printf '{"totalMonthlyCost":"10","pastTotalMonthlyCost":"0","diffTotalMonthlyCost":"lots"}' > "${TMP}/word-diff.json"
bad word-diff 'diffTotalMonthlyCost is "lots", not a number' "${TMP}/word-diff.json"
printf '{"totalMonthlyCost":"NaN","pastTotalMonthlyCost":"0","diffTotalMonthlyCost":"1"}' > "${TMP}/nan-total.json"
bad nan-total "totalMonthlyCost is NaN, not a finite number" "${TMP}/nan-total.json"
bad nan-cap "--max-percent-increase is nan, not a finite number" "${FIX}/increase.json" --max-percent-increase nan
bad word-cap '--max-monthly-increase is "abc", not a number' "${FIX}/increase.json" --max-monthly-increase abc
printf '{"currency":"EUR","totalMonthlyCost":"10","pastTotalMonthlyCost":"0","diffTotalMonthlyCost":"10"}' > "${TMP}/eur.json"
bad eur 'Infracost currency is "EUR"; the caps are USD' "${TMP}/eur.json"
printf '{"totalMonthlyCost":"10","pastTotalMonthlyCost":"10","diffTotalMonthlyCost":"0","projects":[{"name":"ok","metadata":{"errors":[{"code":106,"message":"no IaC"}]}},{"name":"infra/prod","metadata":{"errors":[{"code":101,"message":"plan failed"}]}}]}' > "${TMP}/project-error.json"
bad project-error 'Infracost could not price 1 project(s), so the totals are incomplete; first: "infra/prod": "plan failed"' "${TMP}/project-error.json"
bad negative-cap "--max-monthly-increase is -5; use 0 to turn the cap off" "${FIX}/increase.json" --max-monthly-increase -5

echo "== annotation text is escaped"
run escape "${FIX}/increase.json" --usage-file $'x\n::error::injected%'
grep -qF 'usage file `x\n::error::injected%` not found' "${TMP}/escape/snippet.md" || fail "escape snippet: $(cat "${TMP}/escape/snippet.md")"
[ "$(grep -c '^::' "${TMP}/escape/log")" -eq 1 ] || fail "escape: one annotation expected: $(cat "${TMP}/escape/log")"
grep -qF 'usage file `x\n::error::injected%25` not found' "${TMP}/escape/log" || fail "escape encoding: $(cat "${TMP}/escape/log")"

run escape-json $'nope\n::error::injected'
{ [ "${rc}" -eq 2 ] && [ "$(grep -c '^::' "${TMP}/escape-json/log")" -eq 1 ]; } || fail "escape-json: $(cat "${TMP}/escape-json/log")"

echo "== mkconfig.sh: plan list to infracost.yml"
MKCONFIG="${HERE}/../../.github/actions/infracost/mkconfig.sh"
mkdir -p "${TMP}/plans/stacks/prod" "${TMP}/plans/stacks/dev"
echo '{}' > "${TMP}/plans/stacks/prod/plan.json"
echo '{}' > "${TMP}/plans/stacks/dev/plan.json"
printf 'stacks/prod\nstacks/dev\n' > "${TMP}/stacks.txt"
bash "${MKCONFIG}" "${TMP}/stacks.txt" "${TMP}/plans" "${FIX}/infracost-usage.yml" > "${TMP}/infracost.yml"
diff -u - "${TMP}/infracost.yml" <<CFG || fail "mkconfig output differs"
version: "0.1"
projects:
  - path: "${TMP}/plans/stacks/prod/plan.json"
    name: "stacks/prod"
    usage_file: "${FIX}/infracost-usage.yml"
  - path: "${TMP}/plans/stacks/dev/plan.json"
    name: "stacks/dev"
    usage_file: "${FIX}/infracost-usage.yml"
CFG
printf 'stacks/prod\nstacks/gone\n' > "${TMP}/stacks2.txt"
bash "${MKCONFIG}" "${TMP}/stacks2.txt" "${TMP}/plans" "" > "${TMP}/infracost2.yml" 2> "${TMP}/mk.log"
grep -q 'name: "stacks/prod"' "${TMP}/infracost2.yml" || fail "mkconfig kept prod"
! grep -q 'stacks/gone' "${TMP}/infracost2.yml" || fail "mkconfig must skip stacks without a plan"
! grep -q 'usage_file' "${TMP}/infracost2.yml" || fail "mkconfig must omit usage_file when empty"
grep -q '^::notice title=infracost::stacks/gone has no plan' "${TMP}/mk.log" || fail "mkconfig notice: $(cat "${TMP}/mk.log")"
set +e
bash "${MKCONFIG}" "${TMP}/stacks2.txt" "${TMP}/nowhere" "" > /dev/null 2> "${TMP}/mk2.log"
rc=$?
set -e
[ "${rc}" -eq 1 ] || fail "mkconfig with no plans at all must exit 1, got ${rc}"

# A name YAML would split (': ', ' #') or read as another type stays one quoted scalar.
odd='stacks/a: b #c'
mkdir -p "${TMP}/plans/${odd}"; echo '{}' > "${TMP}/plans/${odd}/plan.json"
printf '%s\n' "${odd}" > "${TMP}/stacks3.txt"
bash "${MKCONFIG}" "${TMP}/stacks3.txt" "${TMP}/plans" "" > "${TMP}/infracost3.yml"
grep -qxF '    name: "stacks/a: b #c"' "${TMP}/infracost3.yml" || fail "mkconfig quoting: $(cat "${TMP}/infracost3.yml")"
: > "${TMP}/empty.txt"
set +e
bash "${MKCONFIG}" "${TMP}/empty.txt" "${TMP}/plans" "" > /dev/null 2>&1
rc=$?
set -e
[ "${rc}" -eq 1 ] || fail "mkconfig with an empty stack list must exit 1, got ${rc}"

echo "== plan.sh: stub tofu"
PLAN="${HERE}/../../.github/actions/infracost/plan.sh"
mkdir -p "${TMP}/bin" "${TMP}/root/stacks/prod" "${TMP}/root/stacks/bad"
cat > "${TMP}/bin/tofu" <<'STUB'
#!/usr/bin/env bash
# init/plan/show stub: plan writes the -out file, show prints JSON; a stack
# with a FAIL file fails its plan after writing the binary.
case "$1" in
  init) exit 0 ;;
  plan) for a in "$@"; do case "$a" in -out=*) echo bin > "${a#-out=}" ;; esac; done
        [ ! -f FAIL ] || exit 1 ;;
  show) echo '{"planned": true}' ;;
esac
STUB
chmod +x "${TMP}/bin/tofu"
printf 'stacks/prod\nstacks/new\n' > "${TMP}/plan-stacks.txt"
TOFU="${TMP}/bin/tofu" RUNNER_TEMP="${TMP}" bash "${PLAN}" "${TMP}/root" "${TMP}/plan-stacks.txt" "${TMP}/out" > "${TMP}/plan.log"
[ "$(cat "${TMP}/out/stacks/prod/plan.json")" = '{"planned": true}' ] || fail "plan.sh: no plan JSON"
[ ! -e "${TMP}/out/stacks/prod/plan.bin" ] || fail "plan.sh must remove plan.bin"
[ ! -e "${TMP}/out/stacks/new" ] || fail "plan.sh must skip a stack missing from the checkout"
grep -q '^::notice title=infracost::stacks/new does not exist' "${TMP}/plan.log" || fail "plan.sh notice: $(cat "${TMP}/plan.log")"
[ -d "${TMP}/tofu-plugin-cache" ] || fail "plan.sh must create the plugin cache under RUNNER_TEMP"
touch "${TMP}/root/stacks/bad/FAIL"
echo stacks/bad > "${TMP}/bad-stacks.txt"
set +e
TOFU="${TMP}/bin/tofu" RUNNER_TEMP="${TMP}" bash "${PLAN}" "${TMP}/root" "${TMP}/bad-stacks.txt" "${TMP}/out" > /dev/null 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "plan.sh must fail when a plan fails"
[ ! -e "${TMP}/out/stacks/bad/plan.bin" ] || fail "plan.sh must remove plan.bin after a failed plan"
for hostile in '../escape' '/abs' 'a/../../b'; do
  echo "${hostile}" > "${TMP}/hostile.txt"
  set +e
  TOFU="${TMP}/bin/tofu" RUNNER_TEMP="${TMP}" bash "${PLAN}" "${TMP}/root" "${TMP}/hostile.txt" "${TMP}/out" > "${TMP}/hostile.log" 2>&1
  rc=$?
  set -e
  { [ "${rc}" -eq 2 ] && grep -q '^::error title=infracost::stack path must be relative' "${TMP}/hostile.log"; } || fail "plan.sh must reject '${hostile}' (rc ${rc})"
done

echo "== removed.sh: each removed stack with a base plan gets an empty head plan (#287)"
REMOVED="${HERE}/../../.github/actions/infracost/removed.sh"
R="${TMP}/removed"; mkdir -p "${R}/head-plans/keep"
for s in keep gone nested/gone; do mkdir -p "${R}/base-plans/${s}"; echo '{"terraform_version": "1.10.0"}' > "${R}/base-plans/${s}/plan.json"; done
echo '{}' > "${R}/head-plans/keep/plan.json"
# never: removed, but it had no base plan.
printf 'gone\nnested/gone\nnever\n' > "${R}/removed.txt"
bash "${REMOVED}" "${R}/removed.txt" "${R}/base-plans" "${R}/head-plans" > "${R}/log"
[ "$(cd "${R}/head-plans" && find . -name plan.json | sort | tr '\n' ' ')" = "./gone/plan.json ./keep/plan.json ./nested/gone/plan.json " ] \
  || fail "removed.sh wrote: $(cd "${R}/head-plans" && find . -name plan.json | sort)"
[ "$(jq -c . "${R}/head-plans/keep/plan.json")" = "{}" ] || fail "removed.sh touched a stack it was not given"
[ "$(jq -c '[.format_version, .terraform_version, .planned_values, (.resource_changes | length)]' "${R}/head-plans/gone/plan.json")" = '["1.2","1.10.0",{"root_module":{}},0]' ] \
  || fail "empty plan shape: $(cat "${R}/head-plans/gone/plan.json")"
grep -qF "removed stacks priced: 2" "${R}/log" || fail "removed.sh count: $(cat "${R}/log")"
grep -qF "never is removed by this pull request but has no base plan" "${R}/log" || fail "removed.sh says why it skips a stack"
set +e
printf '../escape\n' > "${R}/bad.txt"
bash "${REMOVED}" "${R}/bad.txt" "${R}/base-plans" "${R}/head-plans" > "${R}/bad.log" 2>&1
rc=$?
set -e
{ [ "${rc}" -eq 2 ] && grep -q "stack path must be relative" "${R}/bad.log"; } || fail "removed.sh must reject ../escape (rc ${rc})"

echo "== stacks.sh with a stub terramate: changed plus removed, base list failure"
STACKS_SH="${HERE}/../../.github/actions/infracost/stacks.sh"
T="${TMP}/stacks"; mkdir -p "${T}/head" "${T}/base"
cat > "${T}/terramate" <<'STUB'
#!/usr/bin/env bash
# terramate -C <dir> list [--changed --git-change-base <sha>]: prints <dir>/.changed or <dir>/.list
dir="$2"
if [ "${4:-}" = --changed ]; then cat "${dir}/.changed"; else [ ! -f "${dir}/.fail" ] || exit 1; cat "${dir}/.list"; fi
STUB
chmod +x "${T}/terramate"
printf 'stacks/b\nstacks/a\n' > "${T}/head/.changed"
printf 'stacks/a\nstacks/b\nstacks/split/one\n' > "${T}/head/.list"
# stacks/split became a parent of nested stacks; stacks/gone was deleted; stacks/a is unchanged.
printf 'stacks/gone\nstacks/a\nstacks/split\n' > "${T}/base/.list"
TERRAMATE="${T}/terramate" bash "${STACKS_SH}" "${T}/head" "${T}/base" abc123 "${T}/out" "${T}/removed" > "${T}/log"
[ "$(paste -sd, "${T}/out")" = "stacks/a,stacks/b,stacks/gone,stacks/split" ] || fail "stacks.sh out: $(paste -sd, "${T}/out")"
[ "$(paste -sd, "${T}/removed")" = "stacks/gone,stacks/split" ] || fail "stacks.sh removed: $(paste -sd, "${T}/removed")"
grep -qF "stacks: 2 changed on the head ref, 2 removed by it" "${T}/log" || fail "stacks.sh log: $(cat "${T}/log")"
grep -qx "removed: stacks/split" "${T}/log" || fail "stacks.sh names each removed stack"
touch "${T}/base/.fail"
TERRAMATE="${T}/terramate" bash "${STACKS_SH}" "${T}/head" "${T}/base" abc123 "${T}/out" "${T}/removed" > "${T}/log"
[ "$(paste -sd, "${T}/out")" = "stacks/a,stacks/b" ] || fail "base list failure: out $(paste -sd, "${T}/out")"
[ ! -s "${T}/removed" ] || fail "base list failure: removed should be empty"
grep -q "^::warning title=infracost::terramate could not list the base ref" "${T}/log" || fail "base list failure warns"

echo "== redact.py: no sensitive value or literal survives; pricing attributes do (#287)"
REDACT="${HERE}/../../.github/actions/infracost/redact.py"
X="${TMP}/redact"; mkdir -p "${X}/stacks/db" "${X}/empty"
cp "${FIX}/redact/plan.json" "${X}/stacks/db/plan.json"
python3 -I "${REDACT}" "${X}" > "${X}/log"
! grep -o 'SECRET-[a-z-]*' "${X}/stacks/db/plan.json" || fail "a sensitive value survived redaction"
grep -qF "stacks/db/plan.json: 24 value(s) redacted" "${X}/log" || fail "redact count: $(cat "${X}/log")"
r() { jq -c "$1" "${X}/stacks/db/plan.json"; }
[ "$(r '[.resource_changes[0].change.after.instance_class, .planned_values.root_module.resources[0].values.instance_class, .planned_values.root_module.child_modules[0].resources[0].values.instance_type]')" = '["db.t3.small","db.t3.micro","t3.small"]' ] \
  || fail "pricing attributes changed"
[ "$(r '[.configuration.provider_config.aws.expressions.region.constant_value, .planned_values.outputs.name.value, .planned_values.root_module.resources[0].values.tags.owner, .resource_changes[0].change.after.list[0]]')" = '["us-east-1","db","team","ok"]' ] \
  || fail "non-sensitive values changed: $(r '[.configuration.provider_config.aws.expressions.region, .variables.env, .planned_values.outputs.name]')"
[ "$(r '.configuration.root_module.resources[0].expressions.instance_class.references')" = '["var.env"]' ] || fail "references dropped"
[ "$(r '.variables.env.value')" = null ] || fail "a variable value survived"
[ "$(r '[has("resource_drift"), (.resource_changes[0].change | has("generated_config"))]')" = '[false,false]' ] || fail "resource_drift or generated_config kept"
python3 -I "${REDACT}" "${X}" > "${X}/log2"
grep -qF "stacks/db/plan.json: 0 value(s) redacted" "${X}/log2" || fail "a second pass is a no-op"
set +e
echo '{"not": "a plan"}' > "${X}/empty/plan.json"
python3 -I "${REDACT}" "${X}" > "${X}/bad.log" 2>&1; rc=$?
rm "${X}/empty/plan.json"; ln -s "${X}/stacks/db/plan.json" "${X}/empty/plan.json"
python3 -I "${REDACT}" "${X}" > "${X}/link.log" 2>&1; rc2=$?
set -e
{ [ "${rc}" -eq 1 ] && grep -q "not a plan" "${X}/bad.log"; } || fail "redact.py accepted a non-plan (rc ${rc})"
{ [ "${rc2}" -eq 1 ] && grep -q "is a symlink" "${X}/link.log"; } || fail "redact.py followed a symlink (rc ${rc2})"

echo "== bundle-check.sh: only regular files, safe stack names, JSON plans (#287)"
BC="${HERE}/../../.github/actions/infracost/bundle-check.sh"
B="${TMP}/bundle"; mkdir -p "${B}/plans/base/net" "${B}/plans/head/net"
printf 'net\n' > "${B}/stacks.txt"
echo '{"format_version":"1.2"}' > "${B}/plans/base/net/plan.json"
echo '{"format_version":"1.2"}' > "${B}/plans/head/net/plan.json"
bash "${BC}" "${B}" > /dev/null || fail "bundle-check.sh refused a good bundle"
bc_refuses() {  # <want-in-output> <label>
  local out rc
  set +e; out="$(bash "${BC}" "${B}" 2>&1)"; rc=$?; set -e
  { [ "${rc}" -ne 0 ] && grep -qF "$1" <<< "${out}"; } || fail "bundle-check.sh accepted $2 (rc ${rc}): ${out}"
}
ln -s /etc/passwd "${B}/plans/head/net/link"; bc_refuses "something other than files" "a symlink"; rm "${B}/plans/head/net/link"
printf 'net\n../x\n' > "${B}/stacks.txt"; bc_refuses "no '..'" "a '..' stack"; printf 'net\n' > "${B}/stacks.txt"
echo 'nope' > "${B}/plans/head/net/plan.json"; bc_refuses "is not a JSON object" "a broken plan"
echo '{"format_version":"1.2"}' > "${B}/plans/head/net/plan.json"
rm "${B}/stacks.txt"; bc_refuses "no stacks.txt" "a bundle without stacks.txt"

echo "all infracost gate checks passed"
