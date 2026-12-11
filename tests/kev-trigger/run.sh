#!/usr/bin/env bash
# Normalises the recorded KEV, advisories and Vulnrichment samples, then checks
# match.py against the fixture product list and register. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${HERE}/../.."
NORM="${ROOT}/.github/actions/threat-feeds/normalize.py"
MATCH="${ROOT}/.github/actions/kev-trigger/match.py"
FEEDFIX="${ROOT}/tests/threat-feeds/fixtures"
FIX="${HERE}/fixtures"
NOW="2026-10-07T00:00:00Z"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
q() { jq -r "$1" "${TMP}/matches.json"; }

mkdir -p "${TMP}/feeds"
python3 -I "${NORM}" --feed kev --input "${FEEDFIX}/kev.json" --output "${TMP}/feeds/kev.json" --now "${NOW}" > /dev/null
python3 -I "${NORM}" --feed advisories --input "${FEEDFIX}/advisories.json" --output "${TMP}/feeds/advisories.json" --now "${NOW}" > /dev/null
python3 -I "${NORM}" --feed vulnrichment --input "${FEEDFIX}/vulnrichment.json" --output "${TMP}/feeds/vulnrichment.json" --now "${NOW}" > /dev/null

echo "== with register: KEV and advisory matches, exposure and owners from the register"
python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${FIX}/products.json" --register "${FIX}/assets.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches | length')" = "2" ] || fail "expected 2 matches, got $(q '.matches | length'): $(q '[.matches[].id] | join(",")')"
# KEV CVE-2026-88779 (Citrix NetScaler, added 2026-10-04) matches the NetScaler product
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .product')" = "Citrix NetScaler" ] || fail "netscaler kev match"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .exposure')" = "public" ] || fail "exposure from the register (geo-api has a public record)"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .owners | join(",")')" = "team-api,team-edge" ] || fail "owners merge product owner and register owners"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .sla')" = "critical" ] || fail "kev sla critical"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .validate_by')" = "2026-10-10T00:00:00Z" ] || fail "72 h deadline"
# forensic triage: public exposure and KEV forensicTriage=Yes (Vulnrichment says technical impact partial)
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .forensic_triage')" = "true" ] || fail "forensic triage on a public asset with KEV forensicTriage yes"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .ssvc.automatable')" = "yes" ] || fail "ssvc from vulnrichment"
# advisories: the OSGeo advisory matches GeoServer through its product tree (the title does not name it); the old ICS one has expired;
# the revised GeoServer advisory changed on 10-04 but was first published 08-20, so it is not new
[ "$(q '[.matches[] | select(.kind == "advisory")] | length')" = "1" ] || fail "one advisory match"
[ "$(q '.matches[] | select(.kind == "advisory") | .product')" = "GeoServer" ] || fail "geoserver advisory"
[ "$(q '.matches[] | select(.kind == "advisory") | .cves | join(",")')" = "CVE-2026-55555" ] || fail "advisory cve extraction"
[ "$(q '.matches[] | select(.kind == "advisory") | .exposure')" = "internal" ] || fail "a register record decides exposure, even when the product entry says public"
[ "$(q '.matches[] | select(.kind == "advisory") | .owners | join(",")')" = "team-old" ] || fail "owners from the register only"
[ "$(q '.matches[] | select(.kind == "advisory") | .forensic_triage')" = "false" ] || fail "no forensic triage on an advisory"
# the Zammad advisory names no listed product: no match
# unmatched: Zammad (2) are new and match nothing
[ "$(q '.unmatched_kev | length')" = "2" ] || fail "unmatched kev count $(q '.unmatched_kev | length')"
[ "$(q '[.matches[].kind] | sort | join(",")')" = "advisory,kev" ] || fail "kinds"

echo "== without register: exposure and owner from the product entry"
python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${FIX}/products.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .exposure')" = "internal" ] || fail "exposure from product entry"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .forensic_triage')" = "false" ] || fail "no forensic triage when internal"
[ "$(q '.matches[] | select(.id == "CVE-2026-88779") | .owners | join(",")')" = "team-edge" ] || fail "owner from product entry"

echo "== window: one day excludes the 2026-10-02 KEV entries and the 09-30 advisory"
python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${FIX}/products.json" \
  --window-days 1 --now "2026-10-05T00:00:00Z" --output "${TMP}/matches.json" > /dev/null
[ "$(q '[.matches[].id] | join(",")')" = "CVE-2026-88779" ] || fail "window filter: $(q '[.matches[].id] | join(",")')"

echo "== advisories: the title alone matches; neither title nor products: no match"
mkdir -p "${TMP}/title"; cp "${TMP}/feeds/kev.json" "${TMP}/feeds/vulnrichment.json" "${TMP}/title/"
jq '(.entries[] | select(.meta.id == "ICSA-26-273-01") | .meta) |= (.products = [] | .title = "GeoServer multiple vulnerabilities")' \
  "${TMP}/feeds/advisories.json" > "${TMP}/title/advisories.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/title" --products "${FIX}/products.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '[.matches[] | select(.kind == "advisory") | .product] | join(",")')" = "GeoServer" ] || fail "advisory matched by title alone"
jq '(.entries[] | select(.meta.id == "ICSA-26-273-01") | .meta) |= (.products = [] | .title = "OSGeo multiple vulnerabilities")' \
  "${TMP}/feeds/advisories.json" > "${TMP}/title/advisories.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/title" --products "${FIX}/products.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '[.matches[] | select(.kind == "advisory")] | length')" = "0" ] || fail "no product in title or products: no advisory match"

echo "== missing feeds are tolerated"
mkdir -p "${TMP}/onlykev" && cp "${TMP}/feeds/kev.json" "${TMP}/onlykev/"
python3 -I "${MATCH}" --feeds-dir "${TMP}/onlykev" --products "${FIX}/products.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches | length')" = "1" ] || fail "kev only"
[ "$(q '.matches[0].ssvc')" = "null" ] || fail "ssvc null without vulnrichment"

echo "== issue: title, labels and body per match"
python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${FIX}/products.json" --register "${FIX}/assets.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
k='.matches[] | select(.id == "CVE-2026-88779") | .issue'
a='.matches[] | select(.kind == "advisory") | .issue'
[ "$(q "${k}.title")" = "[validation] CVE-2026-88779: Citrix NetScaler" ] || fail "kev issue title: $(q "${k}.title")"
[ "$(q "${k}.labels | join(\",\")")" = "validation:high,security-finding,sla:critical,forensic-triage" ] || fail "kev labels: $(q "${k}.labels | join(\",\")")"
[ "$(q "${a}.title")" = "[validation] CVE-2026-55555: GeoServer" ] || fail "advisory title keyed by its first CVE"
[ "$(q "${a}.labels | join(\",\")")" = "validation:high,security-finding,sla:high" ] || fail "advisory labels"
for want in "**Tier**: High (validate within 72 hours)" "**Validation deadline**: 2026-10-10T00:00:00Z" "### Forensic triage (BOD 26-04)" \
            "SSVC (Vulnrichment): exploitation" "owners: team-api, team-edge" "### Techniques to run" "### Outcome per technique" "### Closure"; do
  grep -qF -- "${want}" <<< "$(q "${k}.body")" || fail "kev body lacks: ${want}"
done
! grep -qF "Forensic triage" <<< "$(q "${a}.body")" || fail "advisory body has a forensic section"
grep -qF -- "- CVEs named: CVE-2026-55555" <<< "$(q "${a}.body")" || fail "advisory body lists its CVEs"
# Template drift: every section of the issue form appears as a heading or bold field in the body.
for label in "Signal source" "Tier" "Validation deadline" "Signal" "Techniques to run" "Outcome per technique" "Closure"; do
  grep -qF "label: ${label}" "${ROOT}/docs/templates/validation-trigger.yml" || fail "form no longer has ${label}"
  grep -qE "^(### ${label}|\*\*${label}\*\*:)" <<< "$(q "${k}.body")" || fail "body lacks the form section ${label}"
done

echo "== forensic triage from SSVC total technical impact alone"
mkdir -p "${TMP}/noflag" && cp "${TMP}/feeds/vulnrichment.json" "${TMP}/noflag/"
jq '.entries[].meta.forensic_triage = null' "${TMP}/feeds/kev.json" > "${TMP}/noflag/kev.json"
echo '{"products": [{"name": "Zammad", "match": ["zammad"], "exposure": "public"}]}' > "${TMP}/zammad.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/noflag" --products "${TMP}/zammad.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches[] | select(.id == "CVE-2026-102490") | .forensic_triage')" = "true" ] || fail "ssvc total on a public product"
[ "$(q '.matches[] | select(.id == "CVE-2026-102489") | .forensic_triage')" = "false" ] || fail "no ssvc record and no flag"
echo '{"products": [{"name": "Zammad", "match": ["zammad"], "exposure": "internal"}]}' > "${TMP}/zammad.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/noflag" --products "${TMP}/zammad.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches[] | select(.id == "CVE-2026-102490") | .forensic_triage')" = "false" ] || fail "ssvc total on an internal product"

echo "== job summary carries counts only"
GITHUB_STEP_SUMMARY="${TMP}/summary.md" python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${FIX}/products.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > "${TMP}/stdout"
! grep -qE "CVE-|NetScaler|GeoServer" "${TMP}/summary.md" "${TMP}/stdout" || fail "summary or log names a CVE or product"

echo "== aliases match whole words only"
echo '{"products": [{"name": "Partial", "match": ["netscal", "citrix netscaler adc"]}]}' > "${TMP}/partial.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/feeds" --products "${TMP}/partial.json" \
  --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(q '.matches | length')" = "0" ] || fail "partial-word alias matched: $(q '[.matches[].id] | join(",")')"

echo "== SBOM components (#324): name, package and CPE hits; near-miss; SBOM-only matches"
mkdir -p "${TMP}/sbomfeeds"
jq '.entries += [
  {"value": "CVE-2026-90001", "type": "cve", "confidence": 100, "first_seen": "2026-10-05T00:00:00Z",
   "meta": {"vendor": "PostgreSQL", "product": "PostgreSQL", "name": "PostgreSQL SQL injection"}},
  {"value": "CVE-2026-90002", "type": "cve", "confidence": 100, "first_seen": "2026-10-05T00:00:00Z",
   "meta": {"vendor": "Apache", "product": "Log4j2", "name": "Apache Log4j2 JNDI injection"}},
  {"value": "CVE-2026-90003", "type": "cve", "confidence": 100, "first_seen": "2026-10-05T00:00:00Z",
   "meta": {"vendor": "OSGeo", "product": "Web Map Server", "name": "OSGeo Web Map Server code injection"}},
  {"value": "CVE-2026-90004", "type": "cve", "confidence": 100, "first_seen": "2026-10-05T00:00:00Z",
   "meta": {"vendor": "Acme", "product": "Widget", "name": "Acme Widget overflow"}},
  {"value": "CVE-2026-90005", "type": "cve", "confidence": 100, "first_seen": "2026-10-05T00:00:00Z",
   "meta": {"vendor": "Postgres Tools", "product": "Multiple Products", "name": "postgresql multiple products"}}]' \
  "${TMP}/feeds/kev.json" > "${TMP}/sbomfeeds/kev.json"
jq '.entries += [
  {"value": "CVE-2026-90002", "type": "cve", "confidence": 100, "meta": {"packages": ["org.apache.logging.log4j:log4j-core"], "cpes": []}},
  {"value": "CVE-2026-90003", "type": "cve", "confidence": 100, "meta": {"packages": [], "cpes": ["geoserver:geoserver"]}}]' \
  "${TMP}/feeds/vulnrichment.json" > "${TMP}/sbomfeeds/vulnrichment.json"
cp -R "${FIX}/sboms" "${TMP}/sboms" && mkdir -p "${TMP}/sboms/sparkgeo/tiles" && echo 'not json' > "${TMP}/sboms/sparkgeo/tiles/tiles.cyclonedx.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/sbomfeeds" --products "${FIX}/products.json" --register "${FIX}/assets.json" \
  --sboms-dir "${TMP}/sboms" --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > "${TMP}/stdout"
s() { q ".matches[] | select(.id == \"$1\") | $2"; }
[ "$(q '[.matches[] | select(.kind == "kev") | .id] | sort | join(",")')" = "CVE-2026-88779,CVE-2026-90001,CVE-2026-90002,CVE-2026-90003" ] \
  || fail "kev matches with SBOMs: $(q '[.matches[] | select(.kind == "kev") | .id] | sort | join(",")')"
[ "$(s CVE-2026-90001 '[.sbom_hits[] | "\(.repo) \(.component) \(.via)"] | join(",")')" = "sparkgeo/geo-api postgresql name" ] \
  || fail "KEV product as a whole word; postgresql-jdbc is a near-miss: $(s CVE-2026-90001 '.sbom_hits')"
[ "$(s CVE-2026-90002 '[.sbom_hits[] | "\(.component) \(.via)"] | join(",")')" = "log4j-core package" ] || fail "Vulnrichment packageName = Maven group:artifact"
[ "$(s CVE-2026-90003 '[.sbom_hits[] | "\(.component) \(.via)"] | join(",")')" = "gs-main cpe" ] || fail "CPE vendor:product of a nested component"
[ "$(s CVE-2026-90001 '"\(.sbom_only) \(.product) \(.repos | join(",")) \(.exposure) \(.owners | join(","))"')" = "true PostgreSQL sparkgeo/geo-api public team-api" ] \
  || fail "an SBOM-only match takes exposure and owners from the register: $(s CVE-2026-90001 '[.sbom_only, .product, .repos, .exposure, .owners]')"
[ "$(s CVE-2026-88779 '"\(.sbom_only) \(.repos | join(",")) \([.sbom_hits[].repo] | join(","))"')" = "false sparkgeo/geo-api,sparkgeo/prescient-infra sparkgeo/prescient-infra" ] \
  || fail "a product-list match gains the SBOM repositories: $(s CVE-2026-88779 '[.repos, .sbom_hits]')"
[ "$(q '[.unmatched_kev[] | split(" ")[0]] | sort | join(",")')" = "CVE-2026-102489,CVE-2026-102490,CVE-2026-90004,CVE-2026-90005" ] \
  || fail "no hit and a generic product stay unmatched: $(q '.unmatched_kev')"
grep -qF "Found only in the SBOMs" <<< "$(s CVE-2026-90001 .issue.body)" || fail "SBOM-only issue body says so"
grep -qF -- "- sparkgeo/geo-api: \`postgresql\` \`16.4\` (by name)" <<< "$(s CVE-2026-90001 .issue.body)" || fail "SBOM hit line in the body"
! grep -qF "Found only in the SBOMs" <<< "$(s CVE-2026-88779 .issue.body)" || fail "a product-list match is not SBOM-only"
grep -qF "::warning title=kev-trigger::1 SBOM file(s) could not be read" "${TMP}/stdout" || fail "a broken SBOM is a warning with a count"
! grep -qF "sparkgeo/" "${TMP}/stdout" || fail "the log names a repository"
grep -qF "3 from SBOMs only, 2 repositories' SBOMs read" "${TMP}/stdout" || fail "summary counts: $(cat "${TMP}/stdout")"

echo "== SBOM exposure: never lowers a product's exposure; unknown for an SBOM-only hit outside the register"
# Without a register: the NetScaler product says internal, an SBOM-only PostgreSQL hit is unknown.
python3 -I "${MATCH}" --feeds-dir "${TMP}/sbomfeeds" --products "${FIX}/products.json" \
  --sboms-dir "${FIX}/sboms" --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(s CVE-2026-90001 .exposure)" = "unknown" ] || fail "SBOM-only with no register: $(s CVE-2026-90001 .exposure)"
# A register that makes prescient-infra (an SBOM-only repo of NetScaler) internal must not lower a public product entry.
jq '.products[0].exposure = "public"' "${FIX}/products.json" > "${TMP}/pub.json"
jq '.assets = [{"repo": "sparkgeo/prescient-infra", "tags": {"owner": "team-old", "exposure": "internal"}}]' "${FIX}/assets.json" > "${TMP}/reg.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/sbomfeeds" --products "${TMP}/pub.json" --register "${TMP}/reg.json" \
  --sboms-dir "${FIX}/sboms" --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(s CVE-2026-88779 '"\(.exposure) \(.forensic_triage) \(.owners | join(","))"')" = "public true team-edge,team-old" ] \
  || fail "SBOM repo lowered exposure: $(s CVE-2026-88779 '[.exposure, .forensic_triage, .owners]')"
# A public register record on an SBOM repo raises an internal product to public.
jq '.assets[0].tags.exposure = "public"' "${TMP}/reg.json" > "${TMP}/regpub.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/sbomfeeds" --products "${FIX}/products.json" --register "${TMP}/regpub.json" \
  --sboms-dir "${FIX}/sboms" --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > /dev/null
[ "$(s CVE-2026-88779 .exposure)" = "public" ] || fail "a public SBOM repo raises exposure"

echo "== SBOM parsing: CPE 2.2 URIs, CycloneDX and SPDX copies merged, a bad shape skipped, the hit cap"
mkdir -p "${TMP}/sb2/acme/app" "${TMP}/sb2/acme/odd"
cat > "${TMP}/sb2/acme/app/app.cyclonedx.json" <<'JSON'
{"bomFormat": "CycloneDX", "components": [{"name": "gs-main", "version": "2.24.0"}]}
JSON
cat > "${TMP}/sb2/acme/app/app.spdx.json" <<'JSON'
{"spdxVersion": "SPDX-2.3", "packages": [{"name": "gs-main", "versionInfo": "2.24.0",
 "externalRefs": [{"referenceType": "cpe22Type", "referenceLocator": "cpe:/a:geoserver:geoserver:2.24.0"}]}]}
JSON
echo '{"bomFormat": "CycloneDX", "components": 5}' > "${TMP}/sb2/acme/odd/odd.cyclonedx.json"
for i in $(seq 1 60); do echo "{\"name\": \"postgresql\", \"version\": \"${i}\"}"; done \
  | jq -s '{bomFormat: "CycloneDX", components: .}' > "${TMP}/sb2/acme/app/many.cyclonedx.json"
python3 -I "${MATCH}" --feeds-dir "${TMP}/sbomfeeds" --products "${FIX}/products.json" \
  --sboms-dir "${TMP}/sb2" --window-days 7 --now "${NOW}" --output "${TMP}/matches.json" > "${TMP}/stdout"
[ "$(s CVE-2026-90003 '[.sbom_hits[] | "\(.component) \(.via)"] | join(",")')" = "gs-main cpe" ] || fail "CPE 2.2 from the SPDX copy of a CycloneDX component"
grep -qF "1 SBOM file(s) could not be read" "${TMP}/stdout" || fail "components: 5 is skipped, not fatal"
[ "$(s CVE-2026-90001 '"\(.sbom_hits | length) \(.sbom_hit_count)"')" = "50 60" ] || fail "hit cap: $(s CVE-2026-90001 '[(.sbom_hits | length), .sbom_hit_count]')"
grep -qF -- "- and 10 more (the list stops at 50)" <<< "$(s CVE-2026-90001 .issue.body)" || fail "body says the list is capped"

echo "== threat-feeds normalize: Vulnrichment keeps affected package names and CPE vendor:product"
jq '.records[0].containers.cna.affected = [{"vendor": "Apache", "product": "Log4j", "packageName": "org.apache.logging.log4j:log4j-core",
     "cpes": ["cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "cpe:2.3:a:*:*:*", "cpe:/a:apache:log4j2:2.0"]}]' "${ROOT}/tests/threat-feeds/fixtures/vulnrichment.json" > "${TMP}/vr.json"
python3 -I "${NORM}" --feed vulnrichment --input "${TMP}/vr.json" --output "${TMP}/vr.out.json" --now "${NOW}" > /dev/null
[ "$(jq -c '.entries[] | select(.value == "CVE-2026-102490") | [.meta.packages, .meta.cpes]' "${TMP}/vr.out.json")" = '[["org.apache.logging.log4j:log4j-core"],["apache:log4j","apache:log4j2"]]' ] \
  || fail "vulnrichment affected: $(jq -c '.entries[0].meta' "${TMP}/vr.out.json")"

echo "all kev-trigger checks passed"
