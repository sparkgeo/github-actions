#!/usr/bin/env bash
# Runs the anonymise composite's script on the sample PostGIS schema with the
# example rules, then checks the dump: no seed value survives in any field,
# each point equals the centre of its raw value's geohash cell (SRID kept),
# the subject's three readings share one cell at precision 3, the fake values
# have the expected shapes, the NOT MASKED column is kept, labels and the anon
# extension are gone, and the presidio scan of the chunked dump finds no
# structured entity. Also: a custom-format (pg_restore) input, an unlabelled
# column and a rule on a missing column each behave as documented (the last
# two fail with no dump). Needs Docker, python3, jq, and presidio
# (PRESIDIO_PYTHON; created here from the composite's hash lock when unset).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
SCRIPT="${ROOT}/.github/actions/anonymise/anonymise.sh"
SCAN="${ROOT}/.github/actions/presidio/scan.py"
RULES="${ROOT}/docs/examples/anon-rules.sql"
IMAGE="${ANON_IMAGE:-$(sed -n '/^  image:/,/default:/s/^ *default: "\(.*\)"$/\1/p' "${ROOT}/.github/actions/anonymise/action.yml")}"
[ -n "${IMAGE}" ] || { echo "FAIL: image digest not found in action.yml" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"; docker rm -f anon-test-src > /dev/null 2>&1 || true' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
anon() {  # <dump> <out dir> <precision> [extra env...]; runs the composite's script
  local dump="$1" out="$2" p="$3"; shift 3
  env IMAGE="${IMAGE}" DUMP="${dump}" RULES="${RULES}" PRECISION="${p}" OUT="${out}" "$@" bash "${SCRIPT}"
}

echo "== scan-list.sh: a value on a cut through one long row is whole in some listed file"
# The long row starts a chunk; its 1000-byte cut falls inside the card number.
{ printf 'COPY t (v) FROM stdin;\n'; head -c 990 /dev/zero | tr '\0' 'x'; printf ' 4111111111111111 '; head -c 3000 /dev/zero | tr '\0' 'y'; printf '\n\\.\n'; } > "${TMP}/long.sql"
bash "${ROOT}/.github/actions/anonymise/scan-list.sh" "${TMP}/long.sql" "${TMP}/long" 1000 > /dev/null
found=0
while IFS= read -r f; do grep -qF 4111111111111111 "${f}" && found=1; done < "${TMP}/long/files.txt"
[ "${found}" -eq 1 ] || fail "the card cut across two chunks is in no listed file: $(cat "${TMP}/long/files.txt")"
grep -q '/seam-[0-9]*\.sql$' "${TMP}/long/files.txt" || fail "no seam file listed for the cut row"

if [ -z "${PRESIDIO_PYTHON:-}" ]; then
  # Same hash-locked set and model checksum as the composite's install step.
  python3 -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps \
    -r "${ROOT}/.github/actions/presidio/requirements.txt"
  WHL="${TMP}/en_core_web_sm-3.8.0-py3-none-any.whl"
  curl -sSfL --retry 3 -o "${WHL}" https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
  sha=$(sed -n 's/^ *en_core_web_sm) SHA=\([0-9a-f]*\) ;;$/\1/p' "${ROOT}/.github/actions/presidio/action.yml")
  echo "${sha}  ${WHL}" | sha256sum -c --quiet -
  "${TMP}/env/bin/python" -m pip install --quiet --disable-pip-version-check --no-deps "${WHL}"
  PRESIDIO_PYTHON="${TMP}/env/bin/python"
fi

echo "== anonymise the sample schema (plain SQL, precision 5)"
anon "${HERE}/fixtures/schema.sql" "${TMP}/out" 5 || fail "anonymise.sh failed"
DUMP="${TMP}/out/anonymised.sql"
[ -s "${DUMP}" ] || fail "no dump"

echo "== no seed value survives"
for needle in "jane.doe@acme-client.com" "acme-client" "731 2222" "130 529 475" "Kits Beach" "bob@example.org" "prefers email" "08:30:00"; do
  grep -qF -- "${needle}" "${DUMP}" && fail "seed value leaked: ${needle}"
done
grep -q "SECURITY LABEL" "${DUMP}" && fail "security labels left in the dump"
grep -q "CREATE EXTENSION IF NOT EXISTS anon" "${DUMP}" && fail "anon extension left in the dump"
grep -q "CREATE EXTENSION IF NOT EXISTS postgis" "${DUMP}" || fail "postgis extension dropped"
grep -q "pg_statistic\|pg_restore_relation_stats\|pg_restore_attribute_stats" "${DUMP}" && fail "planner statistics left in the dump"

echo "== masked shapes and geometry"
[ "$(jq -r '.masked_columns | length' "${TMP}/out/masking.json")" = "9" ] || fail "nine masked columns: $(jq -c .masked_columns "${TMP}/out/masking.json")"
[ "$(jq -r '.unmasked_columns // [] | length' "${TMP}/out/masking.json")" = "0" ] || fail "unlabelled columns: $(jq -c .unmasked_columns "${TMP}/out/masking.json")"
[ "$(jq -r '.tables | keys | join(",")' "${TMP}/out/masking.json")" = "public.location_events,public.users" ] || fail "tables: $(jq -c .tables "${TMP}/out/masking.json")"
python3 -I "${HERE}/check_dump.py" "${DUMP}" 5 || fail "dump checks (precision 5)"

echo "== presidio finds no structured entity in the chunked dump"
bash "${ROOT}/.github/actions/anonymise/scan-list.sh" "${DUMP}" "${TMP}/scan" 2000
chunks="$(wc -l < "${TMP}/scan/files.txt")"
[ "${chunks}" -gt 1 ] || fail "expected the 2000-byte split to give several chunks, got ${chunks}"
set +e
"${PRESIDIO_PYTHON}" -I "${SCAN}" --root "${TMP}" --files-from "${TMP}/scan/files.txt" --include-globs '**/*.sql' \
  --entities CREDIT_CARD,US_SSN,CA_SIN,IBAN_CODE,EMAIL_ADDRESS,PHONE_NUMBER --block-entities CREDIT_CARD,US_SSN,CA_SIN,IBAN_CODE,EMAIL_ADDRESS,PHONE_NUMBER \
  --allowlist "${ROOT}/policies/pii/anon-allowlist.yml" --recognizers "${ROOT}/policies/pii/recognizers.yml" --output "${TMP}/scan.json" > "${TMP}/scan.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 0 ] || fail "presidio found something in the dump (rc ${rc}): $(jq -c '.findings' "${TMP}/scan.json" 2>/dev/null || tail -5 "${TMP}/scan.log")"
[ "$(jq -r '.files | length' "${TMP}/scan.json")" = "${chunks}" ] || fail "not every chunk scanned"

echo "== the seeded subject's raw values are still detected by presidio (control)"
printf 'schema.sql\n' > "${TMP}/raw.txt"
set +e
(cd "${HERE}/fixtures" && "${PRESIDIO_PYTHON}" -I "${SCAN}" --root . --files-from "${TMP}/raw.txt" --include-globs '**/*.sql' \
  --entities EMAIL_ADDRESS,PHONE_NUMBER,CA_SIN --block-entities EMAIL_ADDRESS --score-threshold 0.4 --recognizers "${ROOT}/policies/pii/recognizers.yml" --output "${TMP}/raw.json") > /dev/null 2>&1
set -e
[ "$(jq -r '[.findings[] | select(.entity == "EMAIL_ADDRESS")] | length' "${TMP}/raw.json")" -ge 2 ] || fail "control: raw schema should show the emails"

echo "== custom-format input (pg_restore branch), precision 3: one cell for the trail"
# Build a pg_dump -Fc copy of the fixture in the same image (PostGIS from PGDG).
docker run -d --name anon-test-src -e POSTGRES_HOST_AUTH_METHOD=trust "${IMAGE}" > /dev/null
for _ in $(seq 60); do docker exec anon-test-src pg_isready -U postgres -q 2>/dev/null && break; sleep 2; done
docker exec anon-test-src sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y "postgresql-${PG_MAJOR}" "postgresql-${PG_MAJOR}-postgis-3"' > /dev/null
docker restart anon-test-src > /dev/null
for _ in $(seq 60); do docker exec anon-test-src pg_isready -U postgres -q 2>/dev/null && break; sleep 2; done
docker exec anon-test-src psql -U postgres -q -c 'CREATE EXTENSION postgis' > /dev/null
docker exec -i anon-test-src psql -U postgres -q -v ON_ERROR_STOP=1 < "${HERE}/fixtures/schema.sql" > /dev/null
docker exec anon-test-src pg_dump -U postgres -Fc > "${TMP}/source.dump"
docker rm -f anon-test-src > /dev/null
anon "${TMP}/source.dump" "${TMP}/out3" 3 || fail "anonymise.sh failed on the custom-format dump"
python3 -I "${HERE}/check_dump.py" "${TMP}/out3/anonymised.sql" 3 || fail "dump checks (precision 3)"

echo "== an unlabelled column stops the run before the dump"
{ cat "${HERE}/fixtures/schema.sql"; echo "ALTER TABLE users ADD COLUMN nickname text;"; } > "${TMP}/unlabelled.sql"
set +e; anon "${TMP}/unlabelled.sql" "${TMP}/out-u" 5 > "${TMP}/u.log" 2>&1; rc=$?; set -e
[ "${rc}" -ne 0 ] || fail "unlabelled column: run should fail"
grep -q "::error title=anonymise::no masking rule for public.users.nickname" "${TMP}/u.log" || fail "unlabelled column: no error naming it: $(tail -5 "${TMP}/u.log")"
[ ! -e "${TMP}/out-u/anonymised.sql" ] || fail "unlabelled column: a dump was written"
set +e; anon "${TMP}/unlabelled.sql" "${TMP}/out-w" 5 FAIL_ON_UNLABELLED=false > "${TMP}/w.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "fail-on-unlabelled false: run should pass: $(tail -5 "${TMP}/w.log")"
grep -q "::warning title=anonymise::no masking rule for public.users.nickname" "${TMP}/w.log" || fail "fail-on-unlabelled false: no warning"

echo "== a rule on a missing column stops the run with no dump"
{ cat "${RULES}"; echo "SECURITY LABEL FOR anon ON COLUMN users.no_such_column IS 'MASKED WITH VALUE NULL';"; } > "${TMP}/bad-rules.sql"
set +e; env IMAGE="${IMAGE}" DUMP="${HERE}/fixtures/schema.sql" RULES="${TMP}/bad-rules.sql" PRECISION=5 OUT="${TMP}/out-b" bash "${SCRIPT}" > "${TMP}/b.log" 2>&1; rc=$?; set -e
[ "${rc}" -ne 0 ] || fail "bad rule: run should fail"
[ ! -e "${TMP}/out-b/anonymised.sql" ] || fail "bad rule: a dump was written"

echo "all anonymise checks passed"
