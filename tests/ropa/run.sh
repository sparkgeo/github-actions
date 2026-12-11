#!/usr/bin/env bash
# Checks the ropa composite's check.py: schema validation, completeness
# against the fixture inventory (#115 shape, one PostGIS RDS cluster) and the
# fixture privado report (#99 shape, two third-party sinks), orphans,
# placeholders and the fail-on levels. Needs python3 with PyYAML and
# jsonschema (ROPA_PYTHON; a venv is created here when unset) and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
CHECK="${ROOT}/.github/actions/ropa/check.py"
SCHEMA="${ROOT}/policies/privacy/ropa.schema.json"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

if [ -z "${ROPA_PYTHON:-}" ]; then
  python3 -I -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -I -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r "$(dirname "$0")/../../.github/actions/ropa/requirements.txt"
  ROPA_PYTHON="${TMP}/env/bin/python"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <ropa> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    "${ROPA_PYTHON}" -I "${CHECK}" --ropa "$2" --schema "${SCHEMA}" --output "${TMP}/$1.json" --comment "${TMP}/$1.md" "${@:3}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
n() { jq -r ".$2 | length" "${TMP}/$1.json"; }

echo "== example ropa.yml validates; sessions table and the CRM sink are missing rows"
run ex "${FIX}/ropa.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json"
[ "${rc}" -eq 1 ] || fail "example rc ${rc}: $(cat "${TMP}/ex.log")"
[ "$(n ex schema_errors)" = "0" ] || fail "schema errors: $(jq -c .schema_errors "${TMP}/ex.json")"
[ "$(n ex missing)" = "2" ] || fail "two missing rows: $(jq -c .missing "${TMP}/ex.json")"
grep -q '^::error title=ropa::store stacks/prod:aws_dynamodb_table.sessions (data-class restricted) has no activity in ' "${TMP}/ex.log" || fail "missing store"
grep -q '^::error title=ropa::third-party sink Sinks.ThirdParties.API.api.example-crm.com (api.example-crm.com) is in the privado report but in no activity'"'"'s sinks' "${TMP}/ex.log" || fail "missing processor: $(grep crm "${TMP}/ex.log")"
[ "$(n ex orphans)" = "0" ] || fail "no orphans expected: $(jq -c .orphans "${TMP}/ex.json")"
grep -q '^## RoPA check: 2 activities, 3 sensitive store(s) in the inventory, 0 schema error(s), 2 missing, 0 orphan(s) (fail-on: missing)' "${TMP}/ex.summary" || fail "summary: $(head -1 "${TMP}/ex.summary")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^| `ingest-user-locations` | consent | confidential | aws_rds_cluster.app, aws_s3_bucket.ingest | sendgrid | 90d | team-platform |' "${TMP}/ex.summary" || fail "activity row"
[ "$(head -n 1 "${TMP}/ex.md")" = '<!-- ropa-check -->' ] || fail "comment marker"
[ "$(grep '^missing-count=' "${TMP}/ex.out" | cut -d= -f2)" = "2" ] || fail "missing-count output"

echo "== fail-on none reports the same gaps as warnings and exits 0"
run none "${FIX}/ropa.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json" --fail-on none
[ "${rc}" -eq 0 ] || fail "none rc ${rc}"
[ "$(grep -c '^::warning title=ropa::' "${TMP}/none.log")" -ge 2 ] || fail "warnings in report-only mode"

echo "== complete record passes; a renamed store and a dropped processor are orphans; fail-on all fails"
cat > "${TMP}/complete.yml" <<'EOT'
version: 1
activities:
  - id: ingest-user-locations
    purpose: Deliver location-based alerts to users who opted in
    lawful_basis: consent
    data_subjects: [end-users]
    data_categories: [location, contact]
    classification: confidential
    stores: [aws_rds_cluster.app, aws_s3_bucket.ingest]
    sinks: [sendgrid, example-crm]
    retention: 90d
    processor_dpa: [docs/dpa/sendgrid.pdf, docs/dpa/example-crm.pdf]
    owner: team-platform
  - id: sessions
    purpose: Keep signed-in users signed in between requests
    lawful_basis: contract
    data_subjects: [end-users]
    data_categories: [credentials, device]
    classification: restricted
    stores: [aws_dynamodb_table.sessions]
    retention: 7d
    owner: team-platform
EOT
run ok "${TMP}/complete.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json" --fail-on all
[ "${rc}" -eq 0 ] || fail "complete rc ${rc}: $(cat "${TMP}/ok.log")"
sed -e 's/aws_s3_bucket.ingest]/aws_s3_bucket.ingest, aws_s3_bucket.ingest_v2]/' -e 's/sinks: \[sendgrid, example-crm\]/sinks: [sendgrid, example-crm, mailchimp]/' "${TMP}/complete.yml" > "${TMP}/orphans.yml"
run orph "${TMP}/orphans.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json"
[ "${rc}" -eq 0 ] || fail "orphans are advisory at fail-on missing: $(cat "${TMP}/orph.log")"
[ "$(n orph orphans)" = "2" ] || fail "two orphans: $(jq -c .orphans "${TMP}/orph.json")"
grep -q '^::warning title=ropa::store aws_s3_bucket.ingest_v2 is not in the inventory' "${TMP}/orph.log" || fail "orphan store"
grep -q '^::warning title=ropa::sink mailchimp matches no third-party sink' "${TMP}/orph.log" || fail "orphan sink"
run orph2 "${TMP}/orphans.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json" --fail-on all
[ "${rc}" -eq 1 ] || fail "orphans fail at fail-on all"

echo "== schema errors always fail: bad lawful basis, bad retention, missing lia, unknown field"
cat > "${TMP}/bad.yml" <<'EOT'
version: 1
activities:
  - id: Bad Id
    purpose: TBD
    lawful_basis: because
    data_subjects: []
    data_categories: [contact]
    classification: public
    stores: [aws_rds_cluster.app]
    retention: forever
    owner: team-platform
    extra: nope
  - id: marketing
    purpose: Send product news to people who signed up for the newsletter
    lawful_basis: legitimate_interests
    data_subjects: [subscribers]
    data_categories: [contact]
    classification: confidential
    stores: [aws_rds_cluster.app]
    retention: 24m
    owner: team-marketing
EOT
run bad "${TMP}/bad.yml" --fail-on none
[ "${rc}" -eq 1 ] || fail "schema errors must fail even at fail-on none"
for needle in "activities/0/id: 'Bad Id' does not match" "activities/0/lawful_basis: 'because' is not one of" "activities/0/classification: 'public' is not one of" "activities/0/retention: 'forever' does not match" "activities/0/data_subjects: \[\] should be non-empty" "Additional properties are not allowed ('extra' was unexpected)" "activities/1: 'lia' is a required property"; do
  grep -q "$needle" "${TMP}/bad.log" || fail "schema error missing: $needle; got: $(jq -c .schema_errors "${TMP}/bad.json")"
done
grep -q "activities/0/purpose: 'TBD' is too short" "${TMP}/bad.log" || fail "placeholder purpose"
[ "$(n bad missing)" = "0" ] || fail "schema faults are not counted again as missing rows: $(jq -c .missing "${TMP}/bad.json")"

echo "== a short or partial sink name covers nothing: api, com and crm do not match api.example-crm.com"
for name in api com crm; do
  sed "s/sinks: \[sendgrid, example-crm\]/sinks: [sendgrid, ${name}]/" "${TMP}/complete.yml" > "${TMP}/short.yml"
  run short "${TMP}/short.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json"
  [ "${rc}" -eq 1 ] || fail "sink name ${name} must not cover the CRM sink"
  grep -q 'third-party sink Sinks.ThirdParties.API.api.example-crm.com' "${TMP}/short.log" || fail "CRM sink missing with ${name}"
done
echo "== a parent domain and the full sink id match"
for name in example-crm.com Sinks.ThirdParties.API.api.example-crm.com; do
  sed "s/sinks: \[sendgrid, example-crm\]/sinks: [sendgrid, ${name}]/" "${TMP}/complete.yml" > "${TMP}/dom.yml"
  run dom "${TMP}/dom.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json" --fail-on all
  [ "${rc}" -eq 0 ] || fail "${name} must match: $(cat "${TMP}/dom.log")"
done

echo "== public suffixes cover nothing; the registrable label under a two-part suffix does"
jq '.sinks.third_parties["Sinks.ThirdParties.API.api.vendor.com.au"] = {"name": "vendor", "destinations": ["https://api.vendor.com.au/v1/send"], "sources": [], "files": []}' \
  "${FIX}/privado-report.json" > "${TMP}/privado-au.json"
for name in com co.uk com.au au; do
  sed "s/sinks: \[sendgrid, example-crm\]/sinks: [sendgrid, example-crm, ${name}]/" "${TMP}/complete.yml" > "${TMP}/psl.yml"
  run psl "${TMP}/psl.yml" --inventory "${FIX}/inventory.json" --privado "${TMP}/privado-au.json"
  { [ "${rc}" -eq 1 ] && grep -q 'third-party sink Sinks.ThirdParties.API.api.vendor.com.au' "${TMP}/psl.log"; } || fail "public suffix ${name} must not cover api.vendor.com.au"
done
for name in vendor vendor.com.au; do
  sed "s/sinks: \[sendgrid, example-crm\]/sinks: [sendgrid, example-crm, ${name}]/" "${TMP}/complete.yml" > "${TMP}/psl.yml"
  run psl "${TMP}/psl.yml" --inventory "${FIX}/inventory.json" --privado "${TMP}/privado-au.json" --fail-on all
  [ "${rc}" -eq 0 ] || fail "${name} must cover api.vendor.com.au: $(cat "${TMP}/psl.log")"
done

echo "== an inventory or privado report of the wrong shape is an input error at every fail-on level"
printf '{}' > "${TMP}/empty.json"
printf '{"resources": "nope"}' > "${TMP}/inv-str.json"
printf '{"sinks": {}, "dataFlow": {"storages": []}}' > "${TMP}/rep-nothird.json"
for args in "--inventory ${TMP}/empty.json" "--inventory ${TMP}/inv-str.json" "--privado ${TMP}/empty.json" "--privado ${TMP}/rep-nothird.json"; do
  # shellcheck disable=SC2086  # args holds one flag and one path without spaces
  run shape "${TMP}/complete.yml" ${args} --fail-on none
  # shellcheck disable=SC2016  # the backticks are literal
  { [ "${rc}" -eq 1 ] && grep -q '^::error title=ropa::.*\(has no `resources` list\|has neither `sinks.third_parties`\)' "${TMP}/shape.log"; } || fail "wrong shape ${args}: $(cat "${TMP}/shape.log")"
done

echo "== raw privado.json works like report.json (quoted apiUrl, domains fallback)"
cat > "${TMP}/privado-raw.json" <<'EOT'
{"dataFlow": {"third_parties": [
  {"sourceId": "Data.Sensitive.ContactData.EmailAddress", "sinks": [
    {"id": "Sinks.ThirdParties.API.api.sendgrid.com", "apiUrl": ["\"https://api.sendgrid.com/v3/mail/send\""]},
    {"id": "ThirdParties.SDK.ExampleCrm", "domains": ["api.example-crm.com"]}]}]}}
EOT
run raw "${FIX}/ropa.yml" --inventory "${FIX}/inventory.json" --privado "${TMP}/privado-raw.json" --fail-on none
grep -q 'third-party sink ThirdParties.SDK.ExampleCrm (api.example-crm.com) is in the privado report' "${TMP}/raw.log" || fail "raw report: $(jq -c .missing "${TMP}/raw.json")"
[ "$(jq '[.missing[] | select(test("sendgrid"))] | length' "${TMP}/raw.json")" = "0" ] || fail "sendgrid covered in the raw report"

echo "== stores: stack:id names one stack; a bare id in two stacks covers both with a note"
jq '.resources += [.resources[1] | .stack = "stacks/staging" | .tags["data-class"] = "restricted"]' "${FIX}/inventory.json" > "${TMP}/inv-two.json"
run two "${TMP}/complete.yml" --inventory "${TMP}/inv-two.json" --privado "${FIX}/privado-report.json"
[ "${rc}" -eq 0 ] || fail "bare id covers both stacks: $(cat "${TMP}/two.log")"
grep -q '::warning title=ropa::store aws_s3_bucket.ingest is in 2 stacks' "${TMP}/two.log" || fail "two-stack note"
sed 's/aws_s3_bucket.ingest]/"stacks\/prod:aws_s3_bucket.ingest"]/' "${TMP}/complete.yml" > "${TMP}/qual.yml"
run qual "${TMP}/qual.yml" --inventory "${TMP}/inv-two.json" --privado "${FIX}/privado-report.json"
{ [ "${rc}" -eq 1 ] && grep -q '::error title=ropa::store stacks/staging:aws_s3_bucket.ingest (data-class restricted) has no activity' "${TMP}/qual.log"; } || fail "stack:id: $(cat "${TMP}/qual.log")"

echo "== malformed shapes are schema errors, never a traceback"
printf 'a: [\n' > "${TMP}/m1.yml"
printf -- '- 1\n- 2\n' > "${TMP}/m2.yml"
printf 'version: 1\nactivities: {}\n' > "${TMP}/m3.yml"
printf 'version: 1\nactivities:\n' > "${TMP}/m4.yml"
sed -e 's/stores: \[aws_rds_cluster.app, aws_s3_bucket.ingest\]/stores: aws_rds_cluster.app/' -e 's/sinks: \[sendgrid, example-crm\]/sinks: ~/' "${TMP}/complete.yml" > "${TMP}/m5.yml"
for m in m1 m2 m3 m4 m5; do
  run "${m}" "${TMP}/${m}.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json" --fail-on none
  { [ "${rc}" -eq 1 ] && [ "$(n "${m}" schema_errors)" -ge 1 ] && ! grep -q Traceback "${TMP}/${m}.log"; } || fail "${m}: $(tail -3 "${TMP}/${m}.log")"
done
grep -q "activities/0/stores: 'aws_rds_cluster.app' is not of type 'array'" "${TMP}/m5.log" || fail "stores string"
! grep -q 'store a is not' "${TMP}/m5.log" || fail "a string store is not iterated by character"

echo "== a given input path that is missing or not JSON is an error; an absent one is a note"
run noinv "${FIX}/ropa.yml" --inventory "${TMP}/nope.json" --privado "${FIX}/privado-report.json" --fail-on none
{ [ "${rc}" -eq 1 ] && grep -q "^::error title=ropa::inventory .*nope.json does not exist" "${TMP}/noinv.log" && [ -s "${TMP}/noinv.md" ]; } || fail "missing inventory path"
printf '{nope' > "${TMP}/bad.json"
run badrep "${FIX}/ropa.yml" --privado "${TMP}/bad.json" --fail-on none
{ [ "${rc}" -eq 1 ] && grep -q '^::error title=ropa::privado report .* is not valid JSON' "${TMP}/badrep.log"; } || fail "bad privado report"
run noinputs "${TMP}/complete.yml"
{ [ "${rc}" -eq 0 ] && grep -q '::warning title=ropa::no inventory given' "${TMP}/noinputs.log" && grep -q '::warning title=ropa::no privado report given' "${TMP}/noinputs.log"; } || fail "absent inputs are notes"

echo "== a placeholder owner is a missing row"
sed -e '0,/owner: team-platform/s//owner: TBD/' "${TMP}/complete.yml" > "${TMP}/ph.yml"
run ph "${TMP}/ph.yml" --inventory "${FIX}/inventory.json" --privado "${FIX}/privado-report.json"
{ [ "${rc}" -eq 1 ] && grep -q 'activity ingest-user-locations: owner is empty or a placeholder' "${TMP}/ph.log"; } || fail "owner placeholder"

echo "== missing ropa.yml"
run nofile "${TMP}/nope.yml"
{ [ "${rc}" -eq 1 ] && grep -q 'does not exist; copy docs/examples/ropa.yml' "${TMP}/nofile.log"; } || fail "missing file"

echo "all ropa checks passed"
