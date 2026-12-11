#!/usr/bin/env bash
# Checks the EPSS/KEV/LEV override (#80) against recorded osv-scanner 2.4.0
# output and fixture feeds built with the threat-feeds normaliser, then runs
# the adjusted file through the shared severity gate. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
OVR="${ROOT}/.github/actions/epss-kev-override/override.py"
NORM="${ROOT}/.github/actions/threat-feeds/normalize.py"
GATE="${ROOT}/.github/actions/severity-gate/gate.sh"
FIX="${HERE}/fixtures"
LODASH="${ROOT}/tests/severity-gate/fixtures/osv-node-cvss-8.1.json"
MAL="${ROOT}/tests/osv-scanner/fixtures/osv-mal-and-cve.json"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Feeds in the mirror's envelope: today's kev + epss, and two older epss.
mkdir -p "${TMP}/feeds"
python3 -I "${NORM}" --feed kev --input "${FIX}/kev.json" --output "${TMP}/feeds/kev.json" --now 2026-10-07T13:00:00Z
python3 -I "${NORM}" --feed epss --input "${FIX}/epss-2026-10-07.csv" --output "${TMP}/feeds/epss.json" --now 2026-10-07T13:00:00Z
for d in 2026-08-08 2026-09-07; do
  python3 -I "${NORM}" --feed epss --input "${FIX}/epss-${d}.csv" --output "${TMP}/epss-${d}.json" --now "${d}T13:00:00Z"
done
HIST=("${TMP}/epss-2026-08-08.json" "${TMP}/epss-2026-09-07.json")

run() {  # <findings> <out> [args]; sets rc
  local in="$1" out="$2"; shift 2
  set +e
  GITHUB_OUTPUT="${TMP}/gh-output" python3 -I "${OVR}" --findings "${in}" --output "${TMP}/${out}.json" \
    --feeds-dir "${FEEDS:-${TMP}/feeds}" --snapshot-tag threat-feeds-2026-10-07 --now 2026-10-07T13:00:00Z "$@" > "${TMP}/${out}.log" 2>&1
  rc=$?
  set -e
}
sev() {  # <out> <cve>: adjusted max_severity of the group holding that CVE
  jq -r --arg c "$2" '.results[].packages[].groups[] | select(.aliases | index($c)) | .max_severity' "${TMP}/$1.json"
}
ov() { jq -r --arg c "$2" ".results[].packages[].groups[] | select(.aliases | index(\$c)) | .override | $3" "${TMP}/$1.json"; }
gate() {  # <out> <fail-on>; prints the gate's exit code
  set +e
  GITHUB_OUTPUT="${TMP}/gate-output" FINDINGS_FILE="${TMP}/$1.json" FORMAT=osv-json FAIL_ON="$2" bash "${GATE}" > /dev/null 2>&1
  echo $?
  set -e
}

echo "== defaults with history: KEV, EPSS and LEV each raise one group to critical"
run "${LODASH}" up --epss-history "${HIST[@]}"
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/up.log")"
[ "$(sev up CVE-2020-28500)" = "9.0" ] || fail "KEV-listed 5.3 not raised"
[ "$(sev up CVE-2025-13465)" = "9.0" ] || fail "EPSS 0.15 6.9 not raised"
[ "$(sev up CVE-2020-8203)" = "9.0" ] || fail "LEV 0.62 7.4 not raised"
[ "$(sev up CVE-2021-23337)" = "8.1" ] || fail "8.1 changed without downgrade"
[ "$(ov up CVE-2020-28500 '.applied | join(",")')" = "up:kev" ] || fail "kev reason"
[ "$(ov up CVE-2025-13465 '.applied | join(",")')" = "up:epss" ] || fail "epss reason"
[ "$(ov up CVE-2020-8203 '.applied | join(",")')" = "up:lev" ] || fail "lev reason"
[ "$(ov up CVE-2020-8203 '.cves["CVE-2020-8203"].lev')" = "0.620633" ] || fail "LEV value $(ov up CVE-2020-8203 '.cves["CVE-2020-8203"].lev')"
[ "$(ov up CVE-2020-28500 '.original_max_severity')" = "5.3" ] || fail "original score"
[ "$(jq -r '.results[].packages[].vulnerabilities[] | select(.id == "GHSA-29mw-wpgm-hmr9") | .database_specific.severity' "${TMP}/up.json")" = "CRITICAL" ] \
  || fail "advisory label not raised"
[ "$(ov up CVE-2020-28500 '.original_labels["GHSA-29mw-wpgm-hmr9"]')" = "MODERATE" ] || fail "original label not kept"
[ "$(jq -r '.results[].packages[].vulnerabilities[] | select(.id == "GHSA-35jh-r3h4-6jhm") | .database_specific.severity' "${TMP}/up.json")" = "HIGH" ] \
  || fail "unmoved advisory label changed"
[ "$(ov up CVE-2020-28500 '.snapshot')" = "threat-feeds-2026-10-07" ] || fail "snapshot tag"
[ "$(ov up CVE-2020-28500 '.cves["CVE-2020-28500"].kev_date_added')" = "2026-09-30" ] || fail "KEV date"
[ "$(ov up CVE-2020-28500 '.ssvc.exploitation')" = "active" ] || fail "SSVC exploitation"
[ "$(ov up CVE-2020-28500 '.ssvc.automatable')" = "yes" ] || fail "SSVC automatable (AV:N/PR:N/UI:N)"
[ "$(ov up CVE-2021-23337 '.ssvc.automatable')" = "yes" ] || fail "SSVC automatable: one advisory in the group is PR:N"
[ "$(ov up CVE-2021-23337 '.ssvc | has("exploitation")')" = "false" ] || fail "exploitation set without KEV"
grep -q '^uplifted=3$' "${TMP}/gh-output" || fail "uplifted output: $(cat "${TMP}/gh-output")"
[ "$(gate up critical)" = "1" ] || fail "gate passed a raised finding"

echo "== KEV off, higher EPSS threshold, no history: nothing moves"
run "${LODASH}" none --kev false --epss-threshold 0.5
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/none.log")"
[ "$(sev none CVE-2020-28500)" = "5.3" ] || fail "KEV toggle ignored"
[ "$(sev none CVE-2020-8203)" = "7.4" ] || fail "LEV used without history"
[ "$(ov none CVE-2020-8203 '.cves["CVE-2020-8203"].lev')" = "null" ] || fail "LEV should be unknown"
[ "$(gate none critical)" = "0" ] || fail "gate failed with no critical"
[ "$(gate none high)" = "1" ] || fail "high gate should still fail on 8.1"

echo "== downgrade with history: 8.1 with EPSS < 0.01, not on KEV, LEV < 0.1 drops to medium"
run "${LODASH}" down --epss-history "${HIST[@]}" --downgrade true
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/down.log")"
[ "$(sev down CVE-2021-23337)" = "4.0" ] || fail "8.1 not lowered: $(sev down CVE-2021-23337)"
[ "$(ov down CVE-2021-23337 '.applied | join(",")')" = "down:likelihood" ] || fail "downgrade reason"
[ "$(sev down CVE-2026-2950)" = "9.0" ] || fail "uplift lost under downgrade"
grep -q '^downgraded=1$' "${TMP}/gh-output" || fail "downgraded output"

echo "== automatable is no when every vector needs privileges or interaction"
jq '(.results[].packages[].vulnerabilities[] | select(.id == "GHSA-r5fr-rjxr-66jc") | .severity[].score) |= sub("PR:N"; "PR:H")' \
  "${LODASH}" > "${TMP}/lodash-prh.json"
run "${TMP}/lodash-prh.json" prh
[ "$(ov prh CVE-2021-23337 '.ssvc.automatable')" = "no" ] || fail "SSVC automatable (PR:H only)"

echo "== downgrade without history: LEV unknown, nothing lowered"
run "${LODASH}" nohist --downgrade true
[ "$(sev nohist CVE-2021-23337)" = "8.1" ] || fail "lowered without LEV"

echo "== runtime relevance: not-loaded CVEs drop one row after the uplift"
run "${LODASH}" rt --runtime-relevance "${FIX}/runtime-relevance.json"
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/rt.log")"
[ "$(sev rt CVE-2020-28500)" = "7.0" ] || fail "KEV + not loaded should land at high"
[ "$(ov rt CVE-2020-28500 '.applied | join(",")')" = "up:kev,down:runtime-relevance" ] || fail "runtime reasons"
[ "$(sev rt CVE-2021-23337)" = "4.0" ] || fail "not-loaded 8.1 should drop to medium"
[ "$(sev rt CVE-2025-13465)" = "9.0" ] || fail "no export entry, must not drop"

echo "== downgrade with only 30 days of history: LEV window too short, nothing lowered"
run "${LODASH}" short --epss-history "${TMP}/epss-2026-09-07.json" --downgrade true
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/short.log")"
[ "$(sev short CVE-2021-23337)" = "8.1" ] || fail "lowered on a 30-day LEV window"
grep -q 'spans less than 60 days' "${TMP}/short.log" || fail "short-window notice missing"

echo "== a KEV entry without a parsable dateAdded still counts as KEV"
jq '.entries |= map(del(.first_seen))' "${TMP}/feeds/kev.json" > "${TMP}/kev-nodate.json"
mkdir -p "${TMP}/feeds-nodate"
cp "${TMP}/kev-nodate.json" "${TMP}/feeds-nodate/kev.json"
cp "${TMP}/feeds/epss.json" "${TMP}/feeds-nodate/epss.json"
FEEDS="${TMP}/feeds-nodate" run "${LODASH}" kevnodate
[ "$(sev kevnodate CVE-2020-28500)" = "9.0" ] || fail "KEV entry without first_seen not raised"

echo "== KEV off with history: LEV (a KEV stand-in) does not raise either"
run "${LODASH}" nokev --epss-history "${HIST[@]}" --kev false
[ "$(sev nokev CVE-2020-8203)" = "7.4" ] || fail "LEV raised with kev false"
[ "$(sev nokev CVE-2025-13465)" = "9.0" ] || fail "EPSS uplift lost with kev false"

echo "== downgrade boundary: exactly 7.0 drops to medium"
jq '(.results[].packages[].groups[] | select(.aliases | index("CVE-2021-23337")) | .max_severity) = "7.0"' "${LODASH}" > "${TMP}/lodash-7.json"
run "${TMP}/lodash-7.json" seven --epss-history "${HIST[@]}" --downgrade true
[ "$(sev seven CVE-2021-23337)" = "4.0" ] || fail "7.0 not lowered: $(sev seven CVE-2021-23337)"

echo "== EPSS threshold is inclusive"
run "${LODASH}" edge --epss-threshold 0.15
[ "$(sev edge CVE-2025-13465)" = "9.0" ] || fail "EPSS equal to the threshold not raised"

echo "== downgrade: a CVE missing from the EPSS feed is unknown and never lowered"
mkdir -p "${TMP}/feeds-gap"
cp "${TMP}/feeds/kev.json" "${TMP}/feeds-gap/kev.json"
grep -v '^CVE-2021-23337,' "${FIX}/epss-2026-10-07.csv" > "${TMP}/epss-gap.csv"
python3 -I "${NORM}" --feed epss --input "${TMP}/epss-gap.csv" --output "${TMP}/feeds-gap/epss.json" --now 2026-10-07T13:00:00Z
FEEDS="${TMP}/feeds-gap" run "${LODASH}" gap --epss-history "${HIST[@]}" --downgrade true
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/gap.log")"
[ "$(sev gap CVE-2021-23337)" = "8.1" ] || fail "missing EPSS lowered: $(sev gap CVE-2021-23337)"

echo "== runtime relevance: one workload that loads the package keeps the finding"
jq '.entries += [{"workload": "default/worker", "cve": "CVE-2021-23337", "package": "lodash", "relevant": true}]' \
  "${FIX}/runtime-relevance.json" > "${TMP}/rt-mixed.json"
run "${LODASH}" rtmix --runtime-relevance "${TMP}/rt-mixed.json"
[ "$(sev rtmix CVE-2021-23337)" = "8.1" ] || fail "dropped although another workload loads it"
[ "$(sev rtmix CVE-2020-28500)" = "7.0" ] || fail "unanimous not-loaded entry no longer drops"
jq '.entries |= map(select(.cve != "CVE-2026-4800"))' "${FIX}/runtime-relevance.json" > "${TMP}/rt-partial.json"
run "${LODASH}" rtpart --runtime-relevance "${TMP}/rt-partial.json"
[ "$(sev rtpart CVE-2021-23337)" = "8.1" ] || fail "dropped with one CVE of the group not marked"
jq '.entries |= map(.package = "underscore")' "${FIX}/runtime-relevance.json" > "${TMP}/rt-otherpkg.json"
run "${LODASH}" rtpkg --runtime-relevance "${TMP}/rt-otherpkg.json"
[ "$(sev rtpkg CVE-2021-23337)" = "8.1" ] || fail "dropped on another package's entries"
echo '{"generated_at": "2026-10-07T03:00:00Z"}' > "${TMP}/rt-bad.json"
run "${LODASH}" rtbad --runtime-relevance "${TMP}/rt-bad.json"
[ "${rc}" -eq 1 ] || fail "export without entries accepted (rc ${rc})"

echo "== runtime relevance: a stale, undated, naive-time or other-schema export lowers nothing"
for f in '.generated_at = "2026-10-01T03:00:00Z"' 'del(.generated_at)' '.generated_at = "2026-10-07T03:00:00"' \
         '.generated_at = "2026-12-07T03:00:00Z"' 'del(.schema_version)' '.schema_version = 2'; do
  jq "${f}" "${FIX}/runtime-relevance.json" > "${TMP}/rt-stale.json"
  run "${LODASH}" rtstale --runtime-relevance "${TMP}/rt-stale.json"
  [ "${rc}" -eq 0 ] || fail "${f}: rc ${rc}: $(cat "${TMP}/rtstale.log")"
  [ "$(sev rtstale CVE-2021-23337)" = "8.1" ] || fail "${f}: export lowered a finding"
  grep -q '::warning title=epss-kev-override::runtime-relevance export' "${TMP}/rtstale.log" || fail "${f}: no warning"
done
run "${LODASH}" rtage --runtime-relevance "${FIX}/runtime-relevance.json" --runtime-max-age-days 0.1
[ "$(sev rtage CVE-2021-23337)" = "8.1" ] || fail "export older than runtime-max-age-days lowered a finding"

echo "== package names from the lockfile are escaped in notices and the summary"
jq '(.results[].packages[] | select(.package.name == "lodash") | .package.name) = "lodash\n::error::injected|x"' \
  "${LODASH}" > "${TMP}/lodash-inj.json"
: > "${TMP}/summary.md"
run "${TMP}/lodash-inj.json" inj --summary "${TMP}/summary.md"
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/inj.log")"
grep -q '^::error::' "${TMP}/inj.log" && fail "workflow command injected through a package name"
grep -q 'lodash%0A::error::injected|x' "${TMP}/inj.log" || fail "notice not escaped: $(cat "${TMP}/inj.log")"
grep -q '| lodash ::error::injected\\|x |' "${TMP}/summary.md" || fail "summary cell not escaped: $(cat "${TMP}/summary.md")"

echo "== malicious-package advisories pass through and still block"
run "${MAL}" mal --epss-history "${HIST[@]}"
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/mal.log")"
[ "$(jq '[.results[].packages[].groups[] | select(.ids[0] | startswith("MAL-")) | has("override")] | any' "${TMP}/mal.json")" = "false" ] || fail "MAL group annotated"
[ "$(gate mal none)" = "1" ] || fail "MAL-* no longer blocks"

echo "== wrong feed in feeds-dir is rejected"
cp "${TMP}/feeds/kev.json" "${TMP}/feeds/epss.json"
run "${LODASH}" bad
[ "${rc}" -eq 1 ] || fail "accepted a kev envelope as epss (rc ${rc})"

echo "all epss-kev-override checks passed"
