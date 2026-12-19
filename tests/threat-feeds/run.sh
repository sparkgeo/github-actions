#!/usr/bin/env bash
# Checks normalize.py against trimmed real feed samples, and the threat-feeds
# composite's verify.sh against a built snapshot, and csaf-verify.sh against a
# real CISA CSAF advisory and its signature. Needs python3, jq, sha256sum and gpg.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NORM="${HERE}/../../.github/actions/threat-feeds/normalize.py"
VERIFY="${HERE}/../../.github/actions/threat-feeds/verify.sh"
CSAFV="${HERE}/../../.github/actions/threat-feeds/csaf-verify.sh"
FIX="${HERE}/fixtures"
NOW="2026-10-07T00:00:00Z"
TMP="$(mktemp -d)"
# Stop the gpg-agents the csaf checks start, then remove their homes.
cleanup() {
  for h in "${TMP}"/gpg*; do [ -d "${h}" ] && gpgconf --homedir "${h}" --kill gpg-agent 2>/dev/null; done
  rm -rf "${TMP}"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

norm() {  # <feed> <input> [extra args]; sets rc, writes $TMP/<feed>.json
  local feed="$1" input="$2"; shift 2
  rm -f "${TMP}/${feed}.json"
  set +e
  python3 -I "${NORM}" --feed "${feed}" --input "${input}" --output "${TMP}/${feed}.json" --now "${NOW}" "$@" > "${TMP}/log" 2>&1
  rc=$?
  set -e
}
field() { jq -r "$2" "${TMP}/$1.json"; }

echo "== kev: cve entries, no expiry"
norm kev "${FIX}/kev.json"
[ "${rc}" -eq 0 ] || fail "kev rc ${rc}: $(cat "${TMP}/log")"
[ "$(field kev .feed)" = "kev" ] || fail "kev feed name"
[ "$(field kev .count)" = "3" ] || fail "kev count"
[ "$(field kev '[.entries[].type] | unique | join(",")')" = "cve" ] || fail "kev types"
[ "$(field kev '.entries[0].value')" = "CVE-2026-88779" ] || fail "kev first value"
[ "$(field kev '.entries[0] | has("expires_at")')" = "false" ] || fail "kev must not expire"
[ "$(field kev '.entries[0].meta.due_date')" = "2026-10-07" ] || fail "kev meta.due_date"
[ "$(field kev '.fetched_at')" = "${NOW}" ] || fail "kev fetched_at"
[ "$(field kev '.dropped_count')" = "0" ] || fail "kev dropped_count"

echo "== epss: scores kept as meta"
norm epss "${FIX}/epss.csv"
[ "${rc}" -eq 0 ] || fail "epss rc ${rc}: $(cat "${TMP}/log")"
[ "$(field epss .count)" = "5" ] || fail "epss count"
[ "$(field epss '.entries[] | select(.value == "CVE-2021-44228") | .meta.epss')" = "0.97565" ] || fail "epss score"
[ "$(field epss '.entries[] | select(.value == "CVE-2021-44228") | .meta.percentile')" = "0.99991" ] || fail "epss percentile"
[ "$(field epss '.meta.score_date')" = "2026-10-07T12:00:27Z" ] || fail "epss score_date in envelope"

echo "== threatfox: ip:port split, hashes skipped, 90-day domain expiry"
norm threatfox "${FIX}/threatfox.json"
[ "${rc}" -eq 0 ] || fail "threatfox rc ${rc}: $(cat "${TMP}/log")"
[ "$(field threatfox .count)" = "3" ] || fail "threatfox count $(field threatfox .count)"
[ "$(field threatfox .dropped_count)" = "1" ] || fail "threatfox dropped_count"
[ "$(field threatfox .skipped_count)" = "1" ] || fail "threatfox skipped_count"
[ "$(field threatfox '[.entries[] | .type + ":" + .value] | sort | join(" ")')" = "domain:evil.example.com ip:203.0.113.10 url:http://198.51.100.7/loader.bin" ] || fail "threatfox entries"
[ "$(field threatfox '.entries[] | select(.type == "ip") | .meta.port')" = "4444" ] || fail "threatfox ip port"
[ "$(field threatfox '.entries[] | select(.type == "ip") | .meta.id')" = "1000002" ] || fail "threatfox ioc id kept for redaction"
[ "$(field threatfox '.entries[] | select(.type == "ip") | .confidence')" = "75" ] || fail "threatfox confidence"
[ "$(field threatfox '.entries[] | select(.type == "ip") | .expires_at')" = "2026-11-05T09:00:00Z" ] || fail "ip expiry = last_seen + 30 d"
[ "$(field threatfox '.entries[] | select(.type == "domain") | .expires_at')" = "2027-01-04T12:00:00Z" ] || fail "domain expiry = first_seen + 90 d"
[ "$(field threatfox '.entries[] | select(.type == "url") | .expires_at')" = "2026-12-04T00:00:00Z" ] || fail "url expiry = first_seen + 60 d"

echo "== feodo: 30-day ip expiry from last_online, falls back to first_seen"
norm feodo "${FIX}/feodo.json"
[ "${rc}" -eq 0 ] || fail "feodo rc ${rc}: $(cat "${TMP}/log")"
[ "$(field feodo .count)" = "2" ] || fail "feodo count"
[ "$(field feodo .dropped_count)" = "1" ] || fail "feodo dropped_count"
[ "$(field feodo '[.entries[].value] | sort | join(" ")')" = "192.0.2.50 192.0.2.51" ] || fail "feodo entries"
[ "$(field feodo '.entries[] | select(.value == "192.0.2.50") | .confidence')" = "100" ] || fail "feodo online confidence"
[ "$(field feodo '.entries[] | select(.value == "192.0.2.51") | .confidence')" = "50" ] || fail "feodo offline confidence"
[ "$(field feodo '.entries[] | select(.value == "192.0.2.50") | .meta.malware')" = "QakBot" ] || fail "feodo malware"

echo "== urlhaus: 60-day url expiry, empty last_online"
norm urlhaus "${FIX}/urlhaus.csv"
[ "${rc}" -eq 0 ] || fail "urlhaus rc ${rc}: $(cat "${TMP}/log")"
[ "$(field urlhaus .count)" = "3" ] || fail "urlhaus count"
[ "$(field urlhaus .dropped_count)" = "1" ] || fail "urlhaus dropped_count"
[ "$(field urlhaus '.entries[] | select(.value == "http://new.example.org/y.sh") | .expires_at')" = "2026-12-04T00:00:00Z" ] || fail "urlhaus expiry from dateadded"
[ "$(field urlhaus '.entries[0].meta.threat')" = "malware_download" ] || fail "urlhaus meta.threat"

echo "== advisories: CSAF documents, one entry per document, 90-day expiry from first publication"
norm advisories "${FIX}/advisories.json"
[ "${rc}" -eq 0 ] || fail "advisories rc ${rc}: $(cat "${TMP}/log")"
[ "$(field advisories .count)" = "3" ] || fail "advisories count $(field advisories .count) (the January document expired)"
[ "$(field advisories .dropped_count)" = "1" ] || fail "advisories dropped_count"
[ "$(field advisories .skipped_count)" = "1" ] || fail "advisories skipped_count (no http(s) self link)"
[ "$(field advisories '[.entries[].type] | unique | join(",")')" = "advisory" ] || fail "advisories type"
[ "$(field advisories '.entries[0].value')" = "https://www.cisa.gov/news-events/ics-advisories/va-26-277-01" ] || fail "advisory url prefers the cisa.gov page"
[ "$(field advisories '.entries[1].value')" = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-273-01.json" ] || fail "advisory url falls back to the CSAF file"
[ "$(field advisories '.entries[0].meta.cves | join(",")')" = "CVE-2026-102490,CVE-2026-88779" ] || fail "advisory cves (upper-cased, invalid and trailing-junk ids dropped)"
[ "$(field advisories '.entries[0].meta.id')" = "VA-26-277-01" ] || fail "advisory id"
[ "$(field advisories '.entries[0].first_seen')" = "2026-10-04T12:00:00Z" ] || fail "advisory first_seen from initial_release_date"
[ "$(field advisories '.entries[1].first_seen')" = "2026-09-30T15:30:00Z" ] || fail "republished advisory: first_seen is the CISA republication, not the vendor date"
[ "$(field advisories '.entries[2].first_seen')" = "2026-08-20T00:00:00Z" ] || fail "revised advisory: first_seen is first publication, not the changes.csv time"
[ "$(field advisories '.entries[0].meta.products | join(",")')" = "Zammad,Zammad 6.4,Zammad GmbH" ] || fail "advisory products include full_product_names"
[ "$(field advisories '.entries[0].expires_at')" = "2027-01-02T12:00:00Z" ] || fail "advisory expiry = published + 90 d"
[ "$(field advisories '.entries[1].meta.title')" = "OSGeo multiple vulnerabilities" ] || fail "advisory title"
[ "$(field advisories '.entries[1].meta.products | join(",")')" = "GeoServer,OSGeo" ] || fail "advisory products: vendor and family, not versions"

echo "== vulnrichment: ssvc decision points and highest cvss, records without an id skipped, no drop check"
norm vulnrichment "${FIX}/vulnrichment.json" --previous "${FIX}/previous/threatfox.json"
[ "${rc}" -eq 0 ] || fail "vulnrichment rc ${rc}: $(cat "${TMP}/log")"
[ "$(field vulnrichment .count)" = "2" ] || fail "vulnrichment count"
[ "$(field vulnrichment .skipped_count)" = "1" ] || fail "vulnrichment skipped_count"
[ "$(field vulnrichment '.entries[] | select(.value == "CVE-2026-102490") | .meta.exploitation')" = "active" ] || fail "ssvc exploitation"
[ "$(field vulnrichment '.entries[] | select(.value == "CVE-2026-102490") | .meta.technical_impact')" = "total" ] || fail "ssvc technical impact"
[ "$(field vulnrichment '.entries[] | select(.value == "CVE-2026-102490") | .meta.cvss')" = "8.8" ] || fail "highest cvss across containers"
[ "$(field vulnrichment '.entries[] | select(.value == "CVE-2026-88779") | .meta.automatable')" = "yes" ] || fail "ssvc automatable"
[ "$(field vulnrichment '.entries[] | select(.value == "CVE-2026-88779") | .meta.cvss')" = "null" ] || fail "cvss null when absent"
[ "$(field vulnrichment '.entries[0] | has("expires_at")')" = "false" ] || fail "cve entries never expire"

echo "== advisories: broken JSON is a parse error, a missing publication time keeps the document undated"
printf '{"documents": [\n' > "${TMP}/broken.json"
norm advisories "${TMP}/broken.json"
[ "${rc}" -eq 1 ] || fail "broken JSON: rc ${rc}"
grep -q "cannot parse" "${TMP}/log" || fail "broken JSON is reported as a parse error: $(cat "${TMP}/log")"
[ ! -e "${TMP}/advisories.json" ] || fail "broken feed wrote output"
jq '.documents[0] | del(.changed, .csaf.document.tracking.initial_release_date, .csaf.document.tracking.revision_history) | {documents: [.]}' "${FIX}/advisories.json" > "${TMP}/undated.json"
norm advisories "${TMP}/undated.json"
[ "${rc}" -eq 0 ] || fail "undated advisory rc ${rc}: $(cat "${TMP}/log")"
[ "$(field advisories '.entries[0] | (has("first_seen") and .first_seen != null) or has("expires_at")')" = "false" ] || fail "undated advisory has no first_seen or expiry"
jq '.documents[0] | del(.csaf.document.tracking.initial_release_date, .csaf.document.tracking.revision_history) | {documents: [.]}' "${FIX}/advisories.json" > "${TMP}/csv-dated.json"
norm advisories "${TMP}/csv-dated.json"
[ "$(field advisories '.entries[0].first_seen')" = "2026-10-04T12:00:00Z" ] || fail "no tracking dates: first_seen falls back to the changes.csv time"

echo "== advisories: every document skipped is an error, not an empty feed"
jq '{documents: [.documents[] | select(.csaf.document.tracking.id == "VA-26-276-09")]}' "${FIX}/advisories.json" > "${TMP}/all-skipped.json"
norm advisories "${TMP}/all-skipped.json"
[ "${rc}" -eq 1 ] || fail "all advisories skipped: rc ${rc}"
grep -q "no usable entries" "${TMP}/log" || fail "all skipped is reported: $(cat "${TMP}/log")"

echo "== vulnrichment: an empty window is normal"
echo '{"records": []}' > "${TMP}/vr-empty.json"
norm vulnrichment "${TMP}/vr-empty.json"
[ "${rc}" -eq 0 ] || fail "empty vulnrichment rc ${rc}: $(cat "${TMP}/log")"
[ "$(field vulnrichment .count)" = "0" ] || fail "empty vulnrichment count"

echo "== kev: forensic_triage kept in meta"
[ "$(field kev '.entries[0].meta.forensic_triage')" = "Yes" ] || fail "kev meta.forensic_triage"

echo "== advisories: a windowed feed, no drop check against a larger previous snapshot"
norm advisories "${FIX}/advisories.json" --previous "${FIX}/previous/threatfox.json"
[ "${rc}" -eq 0 ] || fail "advisories ran the drop check: rc ${rc}: $(cat "${TMP}/log")"

echo "== drop check: count below half of previous snapshot fails"
norm threatfox "${FIX}/threatfox.json" --previous "${FIX}/previous/threatfox.json"
[ "${rc}" -eq 2 ] || fail "drop check: expected rc 2, got ${rc}"
grep -q "^::error title=threat-feeds threatfox::" "${TMP}/log" || fail "drop check: missing error annotation"

echo "== drop check: previous within tolerance passes"
jq '.count = 5' "${FIX}/previous/threatfox.json" > "${TMP}/prev.json"
norm threatfox "${FIX}/threatfox.json" --previous "${TMP}/prev.json"
[ "${rc}" -eq 0 ] || fail "drop tolerance: expected rc 0, got ${rc}"

echo "== garbage input fails"
norm kev "${FIX}/garbage.json"
[ "${rc}" -eq 1 ] || fail "garbage: expected rc 1, got ${rc}"

echo "== empty feed fails"
echo '{"vulnerabilities": []}' > "${TMP}/empty.json"
norm kev "${TMP}/empty.json"
[ "${rc}" -eq 1 ] || fail "empty: expected rc 1, got ${rc}"

echo "== drop check: exit 2 writes nothing"
norm threatfox "${FIX}/threatfox.json"
norm threatfox "${FIX}/threatfox.json" --previous "${FIX}/previous/threatfox.json"
[ "${rc}" -eq 2 ] || fail "drop check rerun: expected rc 2, got ${rc}"
[ ! -e "${TMP}/threatfox.json" ] || fail "drop check left an output file"

echo "== drop check: exactly half passes, just under half fails (upstream count 4, before expiry)"
jq '.upstream_count = 8' "${FIX}/previous/threatfox.json" > "${TMP}/prev.json"
norm threatfox "${FIX}/threatfox.json" --previous "${TMP}/prev.json"
[ "${rc}" -eq 0 ] || fail "half: expected rc 0, got ${rc}"
[ "$(field threatfox .upstream_count)" = "4" ] || fail "upstream_count"
jq '.upstream_count = 9' "${FIX}/previous/threatfox.json" > "${TMP}/prev.json"
norm threatfox "${FIX}/threatfox.json" --previous "${TMP}/prev.json"
[ "${rc}" -eq 2 ] || fail "under half: expected rc 2, got ${rc}"

echo "== drop check: unusable previous files are skipped with a warning"
for prev in 'not json' '[]' '{"count": 0}'; do
  printf '%s' "${prev}" > "${TMP}/prev.json"
  norm threatfox "${FIX}/threatfox.json" --previous "${TMP}/prev.json"
  [ "${rc}" -eq 0 ] || fail "previous '${prev}': expected rc 0, got ${rc}"
done
printf 'not json' > "${TMP}/prev.json"
norm threatfox "${FIX}/threatfox.json" --previous "${TMP}/prev.json"
grep -q "^::warning title=threat-feeds threatfox::previous snapshot unreadable" "${TMP}/log" || fail "unreadable previous: missing warning"

echo "== epss: gzip input"
gzip -c "${FIX}/epss.csv" > "${TMP}/epss.csv.gz"
norm epss "${TMP}/epss.csv.gz"
[ "${rc}" -eq 0 ] || fail "epss gz rc ${rc}: $(cat "${TMP}/log")"
[ "$(field epss .count)" = "5" ] || fail "epss gz count"

echo "== threatfox: Auth-Key API shape, malformed rows skipped, IPv6, confidence clamped"
cat > "${TMP}/tf-api.json" <<'JSON'
{"query_status": "ok", "data": [
 {"id": 1234567, "ioc": "203.0.113.10:4444", "ioc_type": "ip:port", "first_seen": "2026-10-01 08:00:00 UTC", "last_seen": "2026-10-06 09:00:00 UTC", "confidence_level": 150, "malware": "win.cobalt_strike", "threat_type": "botnet_cc", "tags": null},
 {"ioc": "[2001:db8::1]:443", "ioc_type": "ip:port", "first_seen": "2026-10-06 08:00:00 UTC", "last_seen": null, "confidence_level": 75},
 {"ioc": "203.0.113.11:notaport", "ioc_type": "ip:port", "first_seen": "2026-10-06 08:00:00 UTC", "confidence_level": 75},
 {"ioc": "999.1.1.1:80", "ioc_type": "ip:port", "first_seen": "2026-10-06 08:00:00 UTC", "confidence_level": 75},
 {"ioc": null, "ioc_type": "domain", "first_seen": "2026-10-06 08:00:00 UTC", "confidence_level": 75},
 {"ioc": "javascript:alert(1)", "ioc_type": "url", "first_seen": "2026-10-06 08:00:00 UTC", "confidence_level": 75},
 {"ioc": "EVIL.Example.NET.", "ioc_type": "domain", "first_seen": "2026-10-06 08:00:00 UTC", "confidence_level": 50}
]}
JSON
norm threatfox "${TMP}/tf-api.json"
[ "${rc}" -eq 0 ] || fail "threatfox api rc ${rc}: $(cat "${TMP}/log")"
[ "$(field threatfox .count)" = "3" ] || fail "threatfox api count $(field threatfox .count)"
[ "$(field threatfox .skipped_count)" = "4" ] || fail "threatfox api skipped_count"
[ "$(field threatfox '[.entries[].value] | sort | join(" ")')" = "2001:db8::1 203.0.113.10 evil.example.net" ] || fail "threatfox api values"
[ "$(field threatfox '.entries[] | select(.value == "203.0.113.10") | .confidence')" = "100" ] || fail "confidence clamp"
[ "$(field threatfox '.entries[] | select(.value == "203.0.113.10") | .meta.id')" = "1234567" ] || fail "threatfox api ioc id kept for redaction"
[ "$(field threatfox '.entries[] | select(.value == "203.0.113.10") | .expires_at')" = "2026-11-05T09:00:00Z" ] || fail "' UTC' timestamps"
echo '{"query_status": "illegal_auth_key", "data": null}' > "${TMP}/tf-bad.json"
norm threatfox "${TMP}/tf-bad.json"
[ "${rc}" -eq 1 ] || fail "threatfox bad auth: expected rc 1, got ${rc}"

echo "== kev: malformed rows skipped, feed kept"
echo '{"vulnerabilities": [{"cveID": "CVE-2026-1000", "dateAdded": "2026-10-01"}, {"cveID": "not-a-cve"}, {"dateAdded": "2026-10-01"}, {"cveID": "cve-2026-1001"}]}' > "${TMP}/kev-bad.json"
norm kev "${TMP}/kev-bad.json"
[ "${rc}" -eq 0 ] || fail "kev malformed rc ${rc}: $(cat "${TMP}/log")"
[ "$(field kev '[.entries[].value] | join(" ")')" = "CVE-2026-1000 CVE-2026-1001" ] || fail "kev malformed values"
[ "$(field kev .skipped_count)" = "2" ] || fail "kev malformed skipped_count"

echo "== feodo: every entry expired publishes count 0"
jq '[.[] | select(.ip_address == "162.243.103.246")]' "${FIX}/feodo.json" > "${TMP}/feodo-old.json"
norm feodo "${TMP}/feodo-old.json"
[ "${rc}" -eq 0 ] || fail "feodo all expired rc ${rc}: $(cat "${TMP}/log")"
[ "$(field feodo .count)" = "0" ] || fail "feodo all expired count"
[ "$(field feodo .upstream_count)" = "1" ] || fail "feodo all expired upstream_count"

echo "== schema_version in every envelope"
[ "$(field feodo .schema_version)" = "1" ] || fail "schema_version"

echo "== verify.sh: clean snapshot passes and reports the oldest fetched_at"
SNAP="${TMP}/snap"; mkdir -p "${SNAP}"
norm kev "${FIX}/kev.json"; cp "${TMP}/kev.json" "${SNAP}/kev.json"
norm epss "${FIX}/epss.csv" --now 2026-10-08T00:00:00Z; cp "${TMP}/epss.json" "${SNAP}/epss.json"
(cd "${SNAP}" && sha256sum kev.json epss.json > SHA256SUMS)
vrun() {  # [verify args]; sets rc, stdout in $TMP/vout, stderr in $TMP/verr
  set +e; "${VERIFY}" "$@" > "${TMP}/vout" 2> "${TMP}/verr"; rc=$?; set -e
}
vrun "${SNAP}" 3 kev epss
[ "${rc}" -eq 0 ] || fail "verify clean rc ${rc}: $(cat "${TMP}/verr")"
[ "$(cat "${TMP}/vout")" = "fetched-at=${NOW}" ] || fail "verify fetched-at: $(cat "${TMP}/vout")"
grep -q "^::warning title=threat-feeds::oldest requested feed was fetched ${NOW}" "${TMP}/verr" || fail "verify: missing stale warning"
vrun "${SNAP}" 100000 kev
grep -q "::warning" "${TMP}/verr" && fail "verify: stale warning under the limit"

echo "== verify.sh: tampered file fails"
cp "${SNAP}/kev.json" "${TMP}/kev.bak"; echo ' ' >> "${SNAP}/kev.json"
vrun "${SNAP}" 3 kev
[ "${rc}" -ne 0 ] || fail "verify: tampered file passed"
cp "${TMP}/kev.bak" "${SNAP}/kev.json"

echo "== verify.sh: feed with no SHA256SUMS line fails"
grep -v ' epss.json$' "${SNAP}/SHA256SUMS" > "${TMP}/sums"; cp "${SNAP}/SHA256SUMS" "${TMP}/sums.bak"; cp "${TMP}/sums" "${SNAP}/SHA256SUMS"
vrun "${SNAP}" 3 kev epss
[ "${rc}" -ne 0 ] || fail "verify: missing SHA256SUMS line passed"
grep -q "SHA256SUMS has no line for epss.json" "${TMP}/verr" || fail "verify: missing-line message"
cp "${TMP}/sums.bak" "${SNAP}/SHA256SUMS"

echo "== verify.sh: missing file fails"
vrun "${SNAP}" 3 kev feodo
[ "${rc}" -ne 0 ] || fail "verify: missing file passed"
grep -q "feodo.json is not in the snapshot" "${TMP}/verr" || fail "verify: missing-file message"

echo "== verify.sh: unknown schema_version fails"
jq -c '.schema_version = 2' "${TMP}/kev.json" > "${SNAP}/kev.json"
(cd "${SNAP}" && sha256sum kev.json epss.json > SHA256SUMS)
vrun "${SNAP}" 3 kev
[ "${rc}" -ne 0 ] || fail "verify: schema_version 2 passed"

echo "== csaf-verify.sh: pinned key signs a real advisory"
DOC="${FIX}/csaf-icsma-26-344-01.json"
"${CSAFV}" keyring "${TMP}/gpg" || fail "csaf: keyring"
"${CSAFV}" verify "${TMP}/gpg" "${DOC}" "${DOC}.asc" || fail "csaf: good signature rejected"

echo "== csaf-verify.sh: tampered advisory fails"
sed 's/"category"/"Category"/' "${DOC}" > "${TMP}/tampered.json"
cmp -s "${DOC}" "${TMP}/tampered.json" && fail "csaf: tamper did not change the fixture"
if "${CSAFV}" verify "${TMP}/gpg" "${TMP}/tampered.json" "${DOC}.asc"; then fail "csaf: tampered advisory passed"; fi

echo "== csaf-verify.sh: signature by another key fails"
export GNUPGHOME="${TMP}/gpg-other"; mkdir -m 700 "${GNUPGHOME}"
gpg --batch --quiet --passphrase '' --quick-gen-key "not cisa <x@example.invalid>" ed25519 sign never 2>/dev/null
gpg --batch --quiet --armor --detach-sign -o "${TMP}/other.asc" "${DOC}" 2>/dev/null
OFPR="$(gpg --batch --with-colons --list-keys | awk -F: '$1=="fpr"{print $10; exit}')"
gpg --batch --armor --export > "${TMP}/other.pub" 2>/dev/null
unset GNUPGHOME
if "${CSAFV}" verify "${TMP}/gpg" "${DOC}" "${TMP}/other.asc"; then fail "csaf: other key's signature passed"; fi
# The same signature also fails with the other key in the keyring: only the pinned fingerprint counts.
gpg --homedir "${TMP}/gpg" --batch --quiet --import "${TMP}/other.pub" 2>/dev/null
if "${CSAFV}" verify "${TMP}/gpg" "${DOC}" "${TMP}/other.asc"; then fail "csaf: other key passed once imported"; fi

echo "== csaf-verify.sh known-bad: matches only the listed path with the listed bytes (#332)"
KB="${TMP}/known-bad.txt"
printf '# comment\n%s  OT/2026/icsma-26-344-01.json  CISA error\t(test)  #538\r\n' "$(sha256sum < "${DOC}" | cut -d' ' -f1)" > "${KB}"
why="$(CSAF_KNOWN_BAD="${KB}" "${CSAFV}" known-bad "${DOC}" OT/2026/icsma-26-344-01.json)" || fail "csaf: listed file not matched"
[ "${why}" = $'CISA error\t(test)  #538' ] || fail "csaf: known-bad reason was '${why}'"
# A non-match exits exactly 1: a usage error or an awk failure (2) must not pass.
kb_miss() {  # <list> <document> <path> <label>
  local rc=0
  CSAF_KNOWN_BAD="$1" "${CSAFV}" known-bad "$2" "$3" > /dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 1 ] || fail "csaf: known-bad on $4 exited ${rc}, not 1"
}
kb_miss "${KB}" "${TMP}/tampered.json" OT/2026/icsma-26-344-01.json "other bytes"
kb_miss "${KB}" "${DOC}" OT/2026/icsa-26-344-02.json "another path"
kb_miss "${TMP}/no-such-file" "${DOC}" OT/2026/icsma-26-344-01.json "a missing list"
# The shipped list exists and every entry is a 64-hex sum, a CSAF path and a reason.
LIST="${HERE}/../../.github/actions/threat-feeds/csaf-known-bad.txt"
[ -f "${LIST}" ] || fail "csaf-known-bad.txt is missing"
bad="$(grep -vE '^(#.*|[0-9a-f]{64}  (IT|OT|VA)/[0-9]{4}/[a-z0-9-]+\.json  .+)?$' "${LIST}" || true)"
[ -z "${bad}" ] || fail "csaf-known-bad.txt has a malformed line: ${bad}"

echo "== csaf-verify.sh: missing signature fails"
if "${CSAFV}" verify "${TMP}/gpg" "${DOC}" "${TMP}/absent.asc"; then fail "csaf: missing signature passed"; fi

# The checks below pin the test key instead of CISA's (CSAF_VERIFY_FPR/KEY).
echo "== csaf-verify.sh: a test key pinned the same way verifies its own signature"
CSAF_VERIFY_FPR="${OFPR}" CSAF_VERIFY_KEY="${TMP}/other.pub" "${CSAFV}" keyring "${TMP}/gpg-pin" || fail "csaf: test keyring"
CSAF_VERIFY_FPR="${OFPR}" "${CSAFV}" verify "${TMP}/gpg-pin" "${DOC}" "${TMP}/other.asc" || fail "csaf: test key good signature rejected"

echo "== csaf-verify.sh: a signature by the pinned key fails once that key is revoked"
REV="${TMP}/gpg-other/openpgp-revocs.d/${OFPR}.rev"
[ -f "${REV}" ] || fail "csaf: no revocation certificate at ${REV}"
sed 's/^:-----BEGIN/-----BEGIN/' "${REV}" | gpg --homedir "${TMP}/gpg-pin" --batch --quiet --import 2>/dev/null
if CSAF_VERIFY_FPR="${OFPR}" "${CSAFV}" verify "${TMP}/gpg-pin" "${DOC}" "${TMP}/other.asc" 2> "${TMP}/revlog"; then
  fail "csaf: revoked key's signature passed"
fi
grep -q 'REVKEYSIG' "${TMP}/revlog" || fail "csaf: revoked-key failure does not name REVKEYSIG: $(cat "${TMP}/revlog")"

echo "== csaf-verify.sh: keyring refuses a key file that is not exactly the pinned key"
: > "${TMP}/empty.asc"
cat "${HERE}/../../.github/actions/threat-feeds/cisa-csaf-signing-key.asc" "${TMP}/other.pub" > "${TMP}/two.asc"
for keyfile in empty two other; do
  case "${keyfile}" in other) kf="${TMP}/other.pub" ;; *) kf="${TMP}/${keyfile}.asc" ;; esac
  if CSAF_VERIFY_KEY="${kf}" "${CSAFV}" keyring "${TMP}/gpg-${keyfile}" > /dev/null; then fail "csaf: keyring accepted the ${keyfile} key file"; fi
done

echo "all threat-feeds checks passed"
