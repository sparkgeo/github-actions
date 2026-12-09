#!/usr/bin/env bash
# Upload a supplier SBOM, and the vendor's CycloneDX VEX when delivered, to
# Dependency-Track as project <supplier> <version> under the parent project
# PARENT (issue #233). Uses PUT /api/v1/bom, GET /api/v1/event/token/<token>
# and PUT /api/v1/vex, which Dependency-Track v4 and v5 both serve.
# Env: DTRACK_URL, DTRACK_API_KEY, SUPPLIER, VERSION, PARENT, SBOM, VEX (optional),
#      VEX_TRUST (review, the default, or accept), DTRACK_WAIT_SECONDS (default 600).
# A vendor's not_affected, false_positive or resolved claim would close the
# finding in Dependency-Track on import. With VEX_TRUST=review it goes in as
# in_triage, the vendor's state and justification kept in the detail, so a
# person accepts it. VEX_TRUST=accept uploads the vendor's states as they are.
# Prints uploaded=true for GITHUB_OUTPUT once the BOM is accepted.
set -euo pipefail
: "${DTRACK_URL:?}" "${DTRACK_API_KEY:?}" "${SUPPLIER:?}" "${VERSION:?}" "${PARENT:?}" "${SBOM:?}"
BASE="${DTRACK_URL%/}"
# The API key must not cross the network in clear text; plain http is allowed only to this host (the test stub).
case "${BASE}" in
  https://*) ;;
  http://127.0.0.1:*|http://localhost:*) ;;
  *) echo "::error title=supplier-sbom::DTRACK_URL must start with https:// (got ${BASE%%://*}://...)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
# The key goes in a header file so it never appears in the process list.
printf 'X-Api-Key: %s\nContent-Type: application/json\n' "${DTRACK_API_KEY}" > "${WORK}/headers"
call() {  # <method> <endpoint> [json body file]: prints the body, fails with the status and body on HTTP >= 400
  local code
  code="$(curl -sS --connect-timeout 10 --max-time 120 --retry 3 --retry-delay 5 --retry-all-errors \
    -o "${WORK}/response" -w '%{http_code}' -X "$1" "${BASE}/api/v1/$2" -H @"${WORK}/headers" ${3:+--data @"$3"})"
  if [ "${code}" -ge 400 ]; then
    echo "::error title=supplier-sbom::Dependency-Track $1 /api/v1/$2 returned HTTP ${code}: $(head -c 300 "${WORK}/response" | tr -d '\r\n')" >&2
    if [ "${code}" = 404 ] && grep -q 'parent' "${WORK}/response"; then
      echo "::error title=supplier-sbom::create the parent project '${PARENT}' (no version) in Dependency-Track once; uploads do not create it" >&2
    fi
    return 1
  fi
  cat "${WORK}/response"
}

base64 -w0 "${SBOM}" > "${WORK}/sbom.b64"
jq -n --arg n "${SUPPLIER}" --arg v "${VERSION}" --arg p "${PARENT}" --rawfile b "${WORK}/sbom.b64" \
  '{projectName: $n, projectVersion: $v, autoCreate: true, parentName: $p, bom: $b}' > "${WORK}/bom.json"
token="$(call PUT bom "${WORK}/bom.json" | jq -r '.token // empty')"
echo "uploaded=true"
echo "::notice title=supplier-sbom::uploaded ${SUPPLIER} ${VERSION} to Dependency-Track (processing token ${token:-none})" >&2

[ -n "${VEX:-}" ] || exit 0
if [ "$(jq -r '.bomFormat // empty' "${VEX}")" != "CycloneDX" ]; then
  # Dependency-Track ingests CycloneDX VEX only; an OpenVEX file stays in the artefact.
  echo "::warning title=supplier-sbom::${VEX} is not CycloneDX VEX; kept in the artefact, not uploaded" >&2
  exit 0
fi
# A VEX applies to the project's findings, which exist only after the BOM is processed: wait for it.
if [ -n "${token}" ]; then
  deadline=$(( $(date +%s) + ${DTRACK_WAIT_SECONDS:-600} ))
  while :; do
    processing="$(call GET "event/token/${token}" | jq -r '.processing')"
    [ "${processing}" = "true" ] || break
    if [ "$(date +%s)" -ge "${deadline}" ]; then
      echo "::error title=supplier-sbom::Dependency-Track was still processing the BOM after ${DTRACK_WAIT_SECONDS:-600}s; the VEX was not uploaded (re-run to upload it)" >&2
      exit 1
    fi
    sleep 5
  done
fi
if [ "${VEX_TRUST:-review}" = accept ]; then
  cp "${VEX}" "${WORK}/vex.cdx.json"
else
  jq '(.vulnerabilities // [])[] |= (if (.analysis.state // "") | IN("not_affected", "false_positive", "resolved")
        then .analysis.detail = ("Vendor VEX claim, not yet reviewed: " + .analysis.state
               + (if .analysis.justification then " (" + .analysis.justification + ")" else "" end)
               + (if .analysis.detail then ". " + .analysis.detail else "" end))
           | .analysis.state = "in_triage" | del(.analysis.justification)
        else . end)' "${VEX}" > "${WORK}/vex.cdx.json"
fi
base64 -w0 "${WORK}/vex.cdx.json" > "${WORK}/vex.b64"
jq -n --arg n "${SUPPLIER}" --arg v "${VERSION}" --rawfile b "${WORK}/vex.b64" \
  '{projectName: $n, projectVersion: $v, vex: $b}' > "${WORK}/vex.json"
call PUT vex "${WORK}/vex.json" > /dev/null
echo "::notice title=supplier-sbom::uploaded the vendor VEX for ${SUPPLIER} ${VERSION} (trust: ${VEX_TRUST:-review})" >&2
