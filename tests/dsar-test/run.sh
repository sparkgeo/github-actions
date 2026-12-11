#!/usr/bin/env bash
# Runs the DSAR harness against a PostGIS container with the example schema
# and scripts (docs/examples/dsar) and the example ropa.yml: the happy path
# passes every assertion; a broken erase script (audit rows keep the id) and
# an export that leaks the bystander fail the right assertions, and so do an
# over-broad erase, a deleted anonymise table, bad subject_keys and a failing
# seed. Needs Docker, psql on PATH, python3 (a venv with the composite's
# hash-locked PyYAML is created here unless DSAR_PYTHON is set), jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
HARNESS="${ROOT}/.github/actions/dsar-test/harness.py"
EX="${ROOT}/docs/examples/dsar"
IMAGE="${DSAR_IMAGE:-postgis/postgis@sha256:94146ac37bc61e2322f88016056c5920729cb8c64c8542ed590af8fc2abdac07}"
TMP="$(mktemp -d)"
NAME="dsar-$$"
PORT="${DSAR_PORT:-55432}"
cleanup() { docker rm -f "${NAME}" > /dev/null 2>&1 || true; rm -rf "${TMP:?}"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
if [ -z "${DSAR_PYTHON:-}" ]; then
  python3 -I -m venv "${TMP}/env"
  "${TMP}/env/bin/python" -I -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r "${ROOT}/.github/actions/dsar-test/requirements.txt"
  DSAR_PYTHON="${TMP}/env/bin/python"
fi

docker run -d --name "${NAME}" -e POSTGRES_PASSWORD=dsar -p "127.0.0.1:${PORT}:5432" "${IMAGE}" > /dev/null
for _ in $(seq 1 90); do
  if grep -q "PostgreSQL init process complete" <<< "$(docker logs "${NAME}" 2>&1)"; then break; fi
  sleep 1
done
export DATABASE_URL="postgresql://postgres:dsar@127.0.0.1:${PORT}/postgres"
for _ in $(seq 1 30); do psql "${DATABASE_URL}" -c "select 1" > /dev/null 2>&1 && break; sleep 1; done
psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 -q -f "${EX}/schema.sql"

run() {  # <name> <erase cmd> <export cmd> [extra harness args, later ones win]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" "${DSAR_PYTHON}" -I "${HARNESS}" --ropa "${ROOT}/docs/examples/ropa.yml" --activities ingest-user-locations \
    --seed "${EX}/seed.sh" --export "$3" --erase "$2" --out "${TMP}/$1" --random-seed "$1" "${@:4}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
passed() { jq -r '.assertions - .failed' "${TMP}/$1/report.json"; }

echo "== example scripts: every assertion passes"
run ok "${EX}/erase.sh" "${EX}/export.sh"
[ "${rc}" -eq 0 ] || fail "happy path rc ${rc}: $(cat "${TMP}/ok.log")"
[ "$(jq -r .failed "${TMP}/ok/report.json")" = "0" ] || fail "failed assertions: $(jq -c '.log | map(select(startswith("- FAIL")))' "${TMP}/ok/report.json")"
[ "$(passed ok)" -ge 20 ] || fail "assertion count $(passed ok)"
grep -q '^- PASS: ingest-user-locations: audit_log.subject_id no longer references the subject (anonymise)' "${TMP}/ok/dsar-log.md" || fail "audit anonymise assertion"
grep -q '^- PASS: foreign key location_events_user_id_fkey holds' "${TMP}/ok/dsar-log.md" || fail "fk assertion"
for col in users.id location_events.user_id audit_log.subject_id; do
  grep -q "^- PASS: ${col}: the bystander's [0-9]* row(s) survived the erasure" "${TMP}/ok/dsar-log.md" || fail "bystander survives in ${col}"
done
grep -q '^- PASS: audit_log: anonymised, not deleted ([0-9]* row(s) kept)' "${TMP}/ok/dsar-log.md" || fail "anonymise keeps rows"
[ -s "${TMP}/ok/export/location_events.json" ] && [ "$(jq length "${TMP}/ok/export/location_events.json")" = "4" ] || fail "export bundle trail"
[ "$(grep '^failed=' "${TMP}/ok.out" | cut -d= -f2)" = "0" ] || fail "failed output"
grep -q '^## DSAR test: ' "${TMP}/ok.log" || fail "summary heading"

echo "== erase that leaves the audit identifier: the anonymise assertion and the column search fail"
sed 's/UPDATE audit_log SET subject_id = NULL, actor = .erased., detail = detail - .name. - .email. || jsonb_build_object(.erased_at., now()) WHERE subject_id = :.id.;/-- audit rows left as they are/' "${EX}/erase.sh" > "${TMP}/erase-bad.sh"; chmod +x "${TMP}/erase-bad.sh"
grep -q "audit rows left" "${TMP}/erase-bad.sh" || fail "bad erase fixture not built"
run bad "${TMP}/erase-bad.sh" "${EX}/export.sh"
[ "${rc}" -eq 1 ] || fail "bad erase must fail"
grep -q '^- FAIL: ingest-user-locations: audit_log.subject_id still references the subject in 1 row(s)' "${TMP}/bad/dsar-log.md" || fail "audit failure: $(grep FAIL "${TMP}/bad/dsar-log.md")"
grep -q '^- FAIL: audit_log: 1 row(s) still hold the subject.s email' "${TMP}/bad/dsar-log.md" || fail "column search failure"

echo "== erase that keeps the trail in an anonymised audit row: the trail assertions fail"
cat > "${TMP}/erase-trail.sh" <<EOT
#!/usr/bin/env bash
set -euo pipefail
psql "\${DATABASE_URL}" -v ON_ERROR_STOP=1 -q -v id="\$1" <<'SQL'
UPDATE audit_log SET detail = detail || jsonb_build_object('trail', (SELECT jsonb_agg(jsonb_build_array(ST_X(geom), ST_Y(geom), at)) FROM location_events WHERE user_id = :'id')) WHERE subject_id = :'id';
SQL
"${EX}/erase.sh" "\$1"
EOT
chmod +x "${TMP}/erase-trail.sh"
run trail "${TMP}/erase-trail.sh" "${EX}/export.sh"
[ "${rc}" -eq 1 ] || fail "an erase that keeps the trail must fail"
for what in "trail point 1" "trail point 4" "trail time 1"; do
  grep -q "^- FAIL: audit_log: 1 row(s) still hold the subject's ${what}\$" "${TMP}/trail/dsar-log.md" || fail "${what}: $(grep FAIL "${TMP}/trail/dsar-log.md")"
done
grep -q "^- PASS: location_events: no column still holds the subject's trail point 1\$" "${TMP}/ok/dsar-log.md" || fail "trail assertion on the happy path"

echo "== export that dumps every user: the bystander assertions fail"
# shellcheck disable=SC2016  # the $vars belong to the generated script, not this one
printf '#!/usr/bin/env bash\nset -euo pipefail\nmkdir -p "$DSAR_OUT"\npsql "$DATABASE_URL" -At -c "select json_agg(u) from users u" > "$DSAR_OUT/users.json"\n' > "${TMP}/export-leaky.sh"; chmod +x "${TMP}/export-leaky.sh"
run leaky "${EX}/erase.sh" "${TMP}/export-leaky.sh"
[ "${rc}" -eq 1 ] || fail "leaky export must fail"
grep -q "^- FAIL: export does not contain the bystander's email" "${TMP}/leaky/dsar-log.md" || fail "bystander leak: $(grep FAIL "${TMP}/leaky/dsar-log.md")"

echo "== ropa.yml without subject_keys is an explicit failure"
printf 'version: 1\nactivities:\n  - id: x\n    stores: [a.b]\n' > "${TMP}/nokeys.yml"
set +e; "${DSAR_PYTHON}" -I "${HARNESS}" --ropa "${TMP}/nokeys.yml" --seed true --export true --erase true --out "${TMP}/nokeys" > "${TMP}/nokeys.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -q 'declares no subject_keys' "${TMP}/nokeys.log"; } || fail "no subject_keys"

echo "== erase that deletes everyone: the bystander assertions fail"
cat > "${TMP}/erase-all.sh" <<'EOT'
#!/usr/bin/env bash
set -euo pipefail
psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 -q -c "UPDATE audit_log SET subject_id = NULL, actor = 'erased', detail = '{}'" -c "DELETE FROM location_events" -c "DELETE FROM users"
EOT
chmod +x "${TMP}/erase-all.sh"
run all "${TMP}/erase-all.sh" "${EX}/export.sh"
{ [ "${rc}" -eq 1 ] && grep -q "^- FAIL: users.id: the bystander had 1 row(s), 0 after the erasure" "${TMP}/all/dsar-log.md"; } || fail "over-broad erase: $(grep FAIL "${TMP}/all/dsar-log.md")"

echo "== erase that deletes the anonymise rows: the kept-rows assertion fails"
cat > "${TMP}/erase-del.sh" <<'EOT'
#!/usr/bin/env bash
set -euo pipefail
psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 -q -v id="$1" <<'SQL'
DELETE FROM audit_log WHERE subject_id = :'id';
DELETE FROM location_events WHERE user_id = :'id';
DELETE FROM users WHERE id = :'id';
SQL
EOT
chmod +x "${TMP}/erase-del.sh"
run del "${TMP}/erase-del.sh" "${EX}/export.sh"
{ [ "${rc}" -eq 1 ] && grep -q "^- FAIL: audit_log: erase anonymise expected the rows to stay, 1 of [0-9]* were deleted" "${TMP}/del/dsar-log.md"; } || fail "deleted anonymise rows: $(grep FAIL "${TMP}/del/dsar-log.md")"

echo "== block-style subject_keys with schema-qualified tables work"
cat > "${TMP}/block.yml" <<'EOT'
version: 1
activities:
  - id: ingest-user-locations
    subject_keys:
      # block style, schema-qualified
      - table: public.users
        column: id
      - table: "public.location_events"
        column: user_id
      - {table: audit_log, column: subject_id, erase: anonymise}
EOT
run block "${EX}/erase.sh" "${EX}/export.sh" --ropa "${TMP}/block.yml"
{ [ "${rc}" -eq 0 ] && grep -q '^- PASS: ropa.yml declares subject_keys (3 table/column pair(s))' "${TMP}/block/dsar-log.md"; } || fail "block style: $(grep FAIL "${TMP}/block/dsar-log.md")"

echo "== an unusable entry, an unknown activity and a failing seed are failures"
printf 'version: 1\nactivities:\n  - id: ingest-user-locations\n    subject_keys:\n      - {table: users}\n      - {table: users, column: id, erase: purge}\n      - {table: users, column: id}\n' > "${TMP}/badkeys.yml"
run badkeys "${EX}/erase.sh" "${EX}/export.sh" --ropa "${TMP}/badkeys.yml"
{ [ "${rc}" -eq 1 ] && [ "$(grep -c '^- FAIL: ingest-user-locations: subject_keys\[[01]\] needs a table, a column and erase' "${TMP}/badkeys/dsar-log.md")" = "2" ]; } || fail "bad entries: $(grep FAIL "${TMP}/badkeys/dsar-log.md")"
run noact "${EX}/erase.sh" "${EX}/export.sh" --activities nope
{ [ "${rc}" -eq 1 ] && grep -q '^- FAIL: activity nope (from --activities) is not in' "${TMP}/noact/dsar-log.md"; } || fail "unknown activity"
run noseed "${EX}/erase.sh" "${EX}/export.sh" --seed false
{ [ "${rc}" -eq 1 ] && grep -q '^- FAIL: seed-command inserted the subject: exit 1' "${TMP}/noseed/dsar-log.md" && ! grep -q 'export script ran' "${TMP}/noseed/dsar-log.md"; } || fail "failing seed stops early"

echo "all dsar-test checks passed"
