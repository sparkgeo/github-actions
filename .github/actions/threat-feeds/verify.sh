#!/usr/bin/env bash
# verify.sh <dir> <max-age-days> <feed>...
# Checks a downloaded threat-feeds snapshot before a consumer reads it:
#   - each requested <feed>.json exists and has its own line in SHA256SUMS,
#     and the file matches that line (a feed missing from SHA256SUMS fails);
#   - each file has the schema_version this composite understands;
#   - warns when the oldest requested feed was fetched more than
#     <max-age-days> ago (the mirror carries a feed forward when its upstream
#     fails, so one stale feed can sit in a fresh release).
# Prints fetched-at=<oldest fetched_at> on stdout for the step output.
# This is an integrity check against SHA256SUMS from the same release; it
# does not prove who published the release.
set -euo pipefail
dir="${1:?dir}"; max_age="${2:?max-age-days}"; shift 2
[ "$#" -gt 0 ] || { echo "::error title=threat-feeds::no feeds requested" >&2; exit 1; }
cd "${dir}"
[ -f SHA256SUMS ] || { echo "::error title=threat-feeds::SHA256SUMS is missing" >&2; exit 1; }

lines=""
for f in "$@"; do
  [ -f "${f}.json" ] || { echo "::error title=threat-feeds::${f}.json is not in the snapshot" >&2; exit 1; }
  line="$(grep -E "^[0-9a-f]{64}  ${f}\.json$" SHA256SUMS || true)"
  [ -n "${line}" ] || { echo "::error title=threat-feeds::SHA256SUMS has no line for ${f}.json" >&2; exit 1; }
  lines+="${line}"$'\n'
done
printf '%s' "${lines}" | sha256sum -c - >&2

oldest=""
for f in "$@"; do
  jq -e '.schema_version == 1' "${f}.json" >/dev/null \
    || { echo "::error title=threat-feeds::${f}.json has schema_version $(jq -c .schema_version "${f}.json"); this composite reads 1" >&2; exit 1; }
  t="$(jq -r .fetched_at "${f}.json")"
  if [ -z "${oldest}" ] || [[ "${t}" < "${oldest}" ]]; then oldest="${t}"; fi
done

age_days=$(( ($(date -u +%s) - $(date -u -d "${oldest}" +%s)) / 86400 ))
if [ "${age_days}" -gt "${max_age}" ]; then
  echo "::warning title=threat-feeds::oldest requested feed was fetched ${oldest} (${age_days} days ago, limit ${max_age}); the mirror may be failing" >&2
fi
echo "fetched-at=${oldest}"
