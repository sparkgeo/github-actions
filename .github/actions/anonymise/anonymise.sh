#!/usr/bin/env bash
# Restore a dump into a throwaway postgresql_anonymizer container with PostGIS,
# apply the masking rules, run static masking, and dump the result (issue #123).
# Env: IMAGE (digest-pinned), DUMP (plain .sql or pg_dump custom format),
# RULES (anon SECURITY LABEL file), PRECISION (geohash characters, exposed to
# the rules as the database setting anon_geo.precision), OUT (output directory),
# POSTGIS_PKG (PGDG apt package, optionally package=version), DB (name),
# FAIL_ON_UNLABELLED (true: stop before the dump when a text, JSON, array or
# geometry column has no anon label; label kept columns 'NOT MASKED').
# Writes OUT/anonymised.sql (no owners, privileges or security labels; every
# extension but anon kept) and OUT/masking.json (labelled columns, text and
# geometry columns left unlabelled, row counts). The container has network
# only for the PGDG install, before the dump is mounted; it is disconnected
# from every network before restore.
set -euo pipefail

: "${IMAGE:?}" "${DUMP:?}" "${RULES:?}" "${OUT:?}"
PRECISION="${PRECISION:-5}"
POSTGIS_PKG="${POSTGIS_PKG:-postgresql-18-postgis-3}"
DB="${DB:-fixtures}"
FAIL_ON_UNLABELLED="${FAIL_ON_UNLABELLED:-true}"
NAME="anon-$$"

# Inputs reach a bash -c string, SQL literals and identifiers: allow only safe shapes.
[[ "${PRECISION}" =~ ^([1-9]|1[0-2])$ ]] || { echo "::error title=anonymise::geohash-precision must be 1-12, got ${PRECISION}"; exit 1; }
[[ "${DB}" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "::error title=anonymise::database must match [a-z_][a-z0-9_]*"; exit 1; }
[[ "${POSTGIS_PKG}" =~ ^postgresql-[0-9]+-postgis-[0-9]+(=[A-Za-z0-9.+~:-]+)?$ ]] || { echo "::error title=anonymise::postgis-package must look like postgresql-18-postgis-3[=version]"; exit 1; }
[ -f "${DUMP}" ] || { echo "::error title=anonymise::dump not found: ${DUMP}"; exit 1; }
[ -f "${RULES}" ] || { echo "::error title=anonymise::masking rules not found: ${RULES}"; exit 1; }
DUMP="$(realpath "${DUMP}")"
mkdir -p "${OUT}"
rm -f "${OUT}/anonymised.sql" "${OUT}/masking.json"
cleanup() { docker rm -f "${NAME}" > /dev/null 2>&1 || true; }
trap cleanup EXIT

wait_ready() {
  for _ in $(seq 1 60); do docker exec "${NAME}" pg_isready -U postgres -q 2>/dev/null && return 0; sleep 1; done
  docker logs "${NAME}" 2>&1 | tail -20
  echo "::error title=anonymise::database did not start"; exit 1
}

# The dump is mounted read-only (no copy on the runner disk); nothing reads it
# until the container is off the network.
docker run -d --name "${NAME}" -e POSTGRES_HOST_AUTH_METHOD=trust -v "${DUMP}:/tmp/source.dump:ro" "${IMAGE}" > /dev/null
# The image's entrypoint runs a temporary server for initialisation (where
# anon is created) and then the real one; wait for the second, not the first.
init_done=""
for _ in $(seq 1 120); do
  if grep -q "PostgreSQL init process complete" <<<"$(docker logs "${NAME}" 2>&1)"; then init_done=1; break; fi
  sleep 1
done
[ -n "${init_done}" ] || { docker logs "${NAME}" 2>&1 | tail -20; echo "::error title=anonymise::image initialisation did not finish in 120 s"; exit 1; }
wait_ready

# The image carries anon but not PostGIS. PGDG builds PostGIS against its
# current server minor, so the server package is upgraded with it and the
# container restarted (anon is ABI-compatible across minors).
PG_MAJOR="$(docker exec "${NAME}" bash -c 'echo "${PG_MAJOR}"')"
docker exec "${NAME}" bash -c "apt-get -o Acquire::Retries=3 update -qq > /dev/null && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y -qq postgresql-${PG_MAJOR} ${POSTGIS_PKG} > /dev/null" \
  || { echo "::error title=anonymise::could not install ${POSTGIS_PKG}"; exit 1; }
docker restart "${NAME}" > /dev/null
wait_ready
for net in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "${NAME}"); do
  docker network disconnect "${net}" "${NAME}"
done
[ -z "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "${NAME}")" ] \
  || { echo "::error title=anonymise::could not take the container off the network"; exit 1; }

# VERBOSITY sqlstate: an error prints only its severity and SQLSTATE, never
# DETAIL ("Failing row contains") or a message that quotes a value. Reproduce
# on a copy of the dump locally to see the full message.
psql() { docker exec -i -e PGOPTIONS="-c client_min_messages=warning" "${NAME}" psql -U postgres -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -q "$@"; }
psql -c "CREATE DATABASE ${DB}"
psql -d "${DB}" -c "CREATE EXTENSION IF NOT EXISTS postgis; CREATE EXTENSION IF NOT EXISTS anon;"

if [ "$(head -c 5 "${DUMP}")" = "PGDMP" ]; then
  # Through psql, so errors stay terse too.
  docker exec "${NAME}" pg_restore --no-owner --no-privileges -f - /tmp/source.dump | psql -d "${DB}" > /dev/null
else
  # Production roles do not exist here: drop ownership and grant statements,
  # never lines inside COPY data.
  awk '/^COPY .* FROM stdin;$/ { c = 1 }
       c { print; if ($0 == "\\.") c = 0; next }
       /^ALTER .* OWNER TO .*;$/ || /^(GRANT|REVOKE) .*;$/ { next }
       { print }' "${DUMP}" | psql -d "${DB}" > /dev/null
fi

docker cp "${RULES}" "${NAME}:/tmp/rules.sql"
# Static masking by the superuser needs anon.nosuperuser off for this session;
# anon.init() loads the fake-data sets the anon.fake_* functions draw from.
psql -c "ALTER DATABASE ${DB} SET anon_geo.precision = '${PRECISION}'"
psql -d "${DB}" -c "SET anon.nosuperuser = off;" -c "SELECT anon.init();" -f /tmp/rules.sql -c "SELECT anon.anonymize_database();" -c "ANALYZE;" > /dev/null
docker exec "${NAME}" psql -U postgres -d "${DB}" -At -c "
  WITH cols AS (
    SELECT c.oid AS relid, a.attnum, n.nspname || '.' || c.relname || '.' || a.attname AS col, format_type(a.atttypid, a.atttypmod) AS typ
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'anon', 'topology', 'tiger', 'tiger_data')
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'))
  SELECT json_build_object(
    'masked_columns', (SELECT json_agg(objname || ' <- ' || label ORDER BY objname) FROM pg_seclabels WHERE provider = 'anon' AND objtype = 'column' AND label <> 'NOT MASKED'),
    'not_masked_columns', (SELECT json_agg(objname ORDER BY objname) FROM pg_seclabels WHERE provider = 'anon' AND objtype = 'column' AND label = 'NOT MASKED'),
    'unmasked_columns', (SELECT json_agg(col || ' (' || typ || ')' ORDER BY col) FROM cols
                          WHERE (typ ~ '^(text|character|citext|json|jsonb|geometry|geography|date|timestamp|time)' OR typ LIKE '%[]')
                            AND NOT EXISTS (SELECT 1 FROM pg_seclabel s WHERE s.provider = 'anon' AND s.classoid = 'pg_class'::regclass AND s.objoid = cols.relid AND s.objsubid = cols.attnum)),
    'tables', (SELECT json_object_agg(n.nspname || '.' || c.relname, c.reltuples::bigint) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE c.oid IN (SELECT relid FROM cols)))" > "${OUT}/masking.json"
python3 -I - "${OUT}/masking.json" "${FAIL_ON_UNLABELLED}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
level = "error" if sys.argv[2] == "true" else "warning"
for col in d.get("unmasked_columns") or []:
    print(f"::{level} title=anonymise::no masking rule for {col}; label it, or label it 'NOT MASKED' to publish it as-is")
print(f"{len(d.get('masked_columns') or [])} masked column(s), {len(d.get('unmasked_columns') or [])} unlabelled text, date or geometry column(s), {sum((d.get('tables') or {}).values())} row(s)")
sys.exit(1 if level == "error" and d.get("unmasked_columns") else 0)
PY
# Streamed to the runner disk: no second copy inside the container. pg_dump 17+
# keeps every extension but the excluded one; --no-statistics keeps planner
# statistics (most-common values) out of the fixture.
docker exec "${NAME}" pg_dump -U postgres -d "${DB}" --no-owner --no-privileges --no-security-labels --no-statistics --exclude-extension anon > "${OUT}/anonymised.sql"

echo "anonymised dump: ${OUT}/anonymised.sql ($(wc -c < "${OUT}/anonymised.sql") bytes)"
