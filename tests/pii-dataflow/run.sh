#!/usr/bin/env bash
# Checks the privado composite's report.py against a privado.json recorded
# from the fixture app (tests/pii-dataflow/fixtures/app) and against a
# trimmed baseline: the summary, the baseline diff, the new-third-party gate
# and the PR comment body. The live scan with the privado image runs in the
# CI job. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
REPORT="${ROOT}/.github/actions/privado/report.py"
FIX="${HERE}/fixtures/privado.json"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${REPORT}" --report "${FIX}" --output "${TMP}/$1.json" --comment "${TMP}/$1.md" "${@:2}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}

echo "== recorded fixture report, no baseline"
run plain
[ "${rc}" -eq 0 ] || fail "plain rc ${rc}: $(cat "${TMP}/plain.log")"
[ "$(jq -r '.sources | length' "${TMP}/plain.json")" = "3" ] || fail "three data elements"
[ "$(jq -r '.destinations | join(",")' "${TMP}/plain.json")" = "https://api.example-crm.com/v1/contacts" ] || fail "third-party destination: $(jq -c .destinations "${TMP}/plain.json")"
[ "$(jq -r '.sinks.third_parties | keys | join(",")' "${TMP}/plain.json")" = "Sinks.ThirdParties.API.api.example-crm.com" ] || fail "third-party sink id"
[ "$(jq -r '.sinks.leakages | keys | join(",")' "${TMP}/plain.json")" = "Leakages.Log.Info" ] || fail "leakage sink"
[ "$(jq -r '.sinks.third_parties["Sinks.ThirdParties.API.api.example-crm.com"].files[0]' "${TMP}/plain.json")" = "app.py:17" ] || fail "file path relative to the code root: $(jq -c '.sinks.third_parties[].files' "${TMP}/plain.json")"
[ "$(jq -r '.baseline' "${TMP}/plain.json")" = "false" ] || fail "no baseline flag"
grep -q '^## PII data flow: 3 data element(s), 2 sink(s), 1 third-party destination(s), ' "${TMP}/plain.summary" || fail "summary heading: $(head -1 "${TMP}/plain.summary")"
grep -qxF '| Email Address | - | Log Info | https://api.example-crm.com/v1/contacts | - |' "${TMP}/plain.summary" || fail "email row: $(grep 'Email Address' "${TMP}/plain.summary" | head -1)"
grep -qxF '| Phone Number | - | - | https://api.example-crm.com/v1/contacts | - |' "${TMP}/plain.summary" || fail "phone row: $(grep 'Phone Number' "${TMP}/plain.summary" | head -1)"
grep -q '^No baseline' "${TMP}/plain.summary" || fail "no-baseline note"
[ "$(head -1 "${TMP}/plain.md")" = '<!-- pii-dataflow -->' ] || fail "comment marker"
[ "$(grep '^source-count=' "${TMP}/plain.out" | cut -d= -f2)" = "3" ] || fail "source-count output"

echo "== baseline without the phone element and without the CRM call: the diff lists them; the gate fails"
jq '.sources |= map(select(.id != "Data.Sensitive.ContactData.PhoneNumber")) | .dataFlow.third_parties = []' "${FIX}" > "${TMP}/baseline.json"
run diff --baseline "${TMP}/baseline.json" --fail-on-new-sinks
[ "${rc}" -eq 1 ] || fail "new third party must fail the job: $(cat "${TMP}/diff.log")"
[ "$(jq -r '.new.sources | join(",")' "${TMP}/diff.json")" = "Data.Sensitive.ContactData.PhoneNumber" ] || fail "new source"
[ "$(jq -r '.new.sinks.third_parties | join(",")' "${TMP}/diff.json")" = "Sinks.ThirdParties.API.api.example-crm.com" ] || fail "new third-party sink"
[ "$(jq -r '.new.destinations | join(",")' "${TMP}/diff.json")" = "https://api.example-crm.com/v1/contacts" ] || fail "new destination"
grep -q '^::error title=pii-dataflow::new third-party data flow Sinks.ThirdParties.API.api.example-crm.com to https://api.example-crm.com/v1/contacts$' "${TMP}/diff.log" || fail "error annotation: $(grep '::' "${TMP}/diff.log")"
grep -q 'this fails the job' "${TMP}/diff.summary" || fail "gate note in summary"
grep -q '\*\*(new)\*\*' "${TMP}/diff.summary" || fail "new marker on the sink row"
[ "$(grep '^new-third-party-count=' "${TMP}/diff.out" | cut -d= -f2)" = "1" ] || fail "new-third-party-count counts the new sink once (its destination comes with it)"

echo "== same diff without the gate: warning, exit 0"
run warn --baseline "${TMP}/baseline.json"
[ "${rc}" -eq 0 ] || fail "warn rc ${rc}"
grep -q '^::warning title=pii-dataflow::new third-party data flow' "${TMP}/warn.log" || fail "warning annotation"

echo "== identical baseline: nothing new, gate passes"
run same --baseline "${FIX}" --fail-on-new-sinks
[ "${rc}" -eq 0 ] || fail "same rc ${rc}"
[ "$(jq -r '[.new.sources, .new.destinations, .new.flows] | map(length) | add' "${TMP}/same.json")" = "0" ] || fail "nothing new"

echo "== an existing third-party sink gains a data element: a new flow, the gate fails"
jq '.dataFlow.third_parties |= map(select(.sourceId != "Data.Sensitive.ContactData.PhoneNumber"))' "${FIX}" > "${TMP}/flow-base.json"
run flow --baseline "${TMP}/flow-base.json" --fail-on-new-sinks
[ "${rc}" -eq 1 ] || fail "new flow to an existing third-party sink must fail: $(cat "${TMP}/flow.log")"
[ "$(jq -r '[.new.sinks.third_parties, .new.destinations] | map(length) | add' "${TMP}/flow.json")" = "0" ] || fail "no new sink or destination in the flow case"
grep -q '^::error title=pii-dataflow::Phone Number now reaches third-party sink Sinks.ThirdParties.API.api.example-crm.com$' "${TMP}/flow.log" || fail "flow annotation: $(grep '::' "${TMP}/flow.log")"
grep -q 'now reaches existing sink' "${TMP}/flow.md" || fail "flow listed in the comment"
[ "$(grep '^new-third-party-count=' "${TMP}/flow.out" | cut -d= -f2)" = "1" ] || fail "flow counted"

echo "== an existing sink gains a destination: listed, gated"
jq '.dataFlow.third_parties |= map(.sinks |= map(.apiUrl = ["\"https://api.example-crm.com/v0/old\""]))' "${FIX}" > "${TMP}/dest-base.json"
run dest --baseline "${TMP}/dest-base.json" --fail-on-new-sinks
[ "${rc}" -eq 1 ] || fail "new destination on an existing sink must fail: $(cat "${TMP}/dest.log")"
[ "$(jq -r '.new.sinks.third_parties | length' "${TMP}/dest.json")" = "0" ] || fail "no new sink in the destination case"
[ "$(jq -r '.new.destinations | join(",")' "${TMP}/dest.json")" = "https://api.example-crm.com/v1/contacts" ] || fail "new destination: $(jq -c .new.destinations "${TMP}/dest.json")"
# shellcheck disable=SC2016  # literal Markdown backticks
grep -qF 'new destination `https://api.example-crm.com/v1/contacts` on an existing sink' "${TMP}/dest.md" || fail "destination listed in the comment"
[ "$(grep '^new-third-party-count=' "${TMP}/dest.out" | cut -d= -f2)" = "1" ] || fail "destination counted once"

echo "== the gate without a baseline fails closed; an explicit bootstrap passes and is marked"
run gatenobase --fail-on-new-sinks
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=pii-dataflow::fail-on-new-sinks has no baseline' "${TMP}/gatenobase.log"; } || fail "gate without baseline: $(cat "${TMP}/gatenobase.log")"
[ "$(jq -r '.baseline' "${TMP}/gatenobase.json")" = "false" ] || fail "report still written, marked without baseline"
run bootstrap --fail-on-new-sinks --allow-no-baseline
[ "${rc}" -eq 0 ] || fail "bootstrap rc ${rc}: $(cat "${TMP}/bootstrap.log")"

echo "== a baseline path that does not exist is an error, not a first run"
run nobase --baseline "${TMP}/missing.json" --fail-on-new-sinks
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=pii-dataflow::baseline .* does not exist' "${TMP}/nobase.log"; } || fail "missing baseline: $(cat "${TMP}/nobase.log")"

echo "== a report or baseline that is not JSON is an error, not a traceback"
printf '{not json' > "${TMP}/bad.json"
run badbase --baseline "${TMP}/bad.json"
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=pii-dataflow::baseline .* is not valid JSON' "${TMP}/badbase.log" && ! grep -q Traceback "${TMP}/badbase.log"; } || fail "bad baseline: $(cat "${TMP}/badbase.log")"
set +e; python3 -I "${REPORT}" --report "${TMP}/bad.json" > "${TMP}/badrep.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=pii-dataflow::privado report .* is not valid JSON' "${TMP}/badrep.log"; } || fail "bad report: $(cat "${TMP}/badrep.log")"

echo "== a source without an id is skipped, not a crash"
jq '.sources += [{"name": "no id"}]' "${FIX}" > "${TMP}/noid.json"
set +e; python3 -I "${REPORT}" --report "${TMP}/noid.json" > "${TMP}/noid.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "source without id: $(tail -3 "${TMP}/noid.log")"

echo "== explicit nulls in the report are treated as empty"
jq '.sources += [{"name": "no id"}] | .collections = null | .dataFlow.storages = null | .dataFlow.third_parties[0].sinks[0].paths = null' "${FIX}" > "${TMP}/nulls.json"
set +e; python3 -I "${REPORT}" --report "${TMP}/nulls.json" > "${TMP}/nulls.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "nulls: $(tail -3 "${TMP}/nulls.log")"

echo "== missing report is an error"
set +e; python3 -I "${REPORT}" --report "${TMP}/nope.json" > "${TMP}/nope.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=pii-dataflow::privado report .* does not exist' "${TMP}/nope.log"; } || fail "missing report"

echo "all pii-dataflow checks passed"
