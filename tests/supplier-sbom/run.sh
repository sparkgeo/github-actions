#!/usr/bin/env bash
# Supplier SBOM intake (issue #233): sbom.py (schema check, origin marking,
# unidentified components) and upload.sh against a stub Dependency-Track.
# Usage: tests/supplier-sbom/run.sh <venv bin dir with cyclonedx-python-lib[json-validation]>
set -euo pipefail
BIN="${1:?usage: run.sh <venv bin dir>}"
[ -x "${BIN}/python" ] || { echo "run.sh: ${BIN}/python not found; pass a venv with requirements.txt installed"; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${HERE}/../../.github/actions/supplier-sbom"
WORK="$(mktemp -d)"
STUB_PID=""
trap '[ -z "${STUB_PID}" ] || kill "${STUB_PID}"; find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
sbompy() { "${BIN}/python" -I "${ACTION}/sbom.py" --output "${WORK}/out.json" --supplier acme-geo-sdk --version 4.2.0 "$@" 2> "${WORK}/stderr"; }

# A minimal valid CycloneDX 1.6 document: one identified component, one with
# nothing to match on, and a nested one with a purl but no version.
jq -n '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components: [
  {type: "library", name: "zlib", version: "1.2.11", cpe: "cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"},
  {type: "file", name: "vendor-blob", components: [{type: "library", name: "inner", purl: "pkg:generic/inner"}]}]}' > "${WORK}/in.json"

status=0; sbompy --input "${WORK}/in.json" --origin generated-from-binary --tool cve-bin-tool > "${WORK}/counts" || status=$?
check "valid SBOM passes with counts (nested, version-less purl)" "$(tr '\n' ' ' < "${WORK}/counts")${status}" "component-count=3 unidentified-count=2 0"
check "unidentified components are warned about" "$(grep -c 'vendor-blob, inner' "${WORK}/stderr")" "1"
check "generated SBOM is marked as ours" \
  "$(jq -r '[(.metadata.properties[] | select(.name == "sparkgeo:sbom-origin") | .value), .metadata.component.name, (.metadata.component.description | test("not an SBOM from the supplier"))] | join(" ")' "${WORK}/out.json")" \
  "generated-from-binary acme-geo-sdk true"

# cve-bin-tool's own root component (the scanned file) is dropped and its tree hangs off the supplier.
jq -n '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
  metadata: {component: {type: "application", "bom-ref": "CDXRef-DOCUMENT", name: "SBOM_CVEBINTOOL-sdk"}},
  components: [{type: "application", "bom-ref": "1-CVEBINTOOL-sdk", name: "CVEBINTOOL-sdk"},
               {type: "library", "bom-ref": "2-zlib", name: "zlib", version: "1.2.11", cpe: "cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"}],
  dependencies: [{ref: "CDXRef-DOCUMENT", dependsOn: ["1-CVEBINTOOL-sdk"]}, {ref: "1-CVEBINTOOL-sdk", dependsOn: ["2-zlib"]}]}' > "${WORK}/gen.json"
sbompy --input "${WORK}/gen.json" --origin generated-from-binary --tool cve-bin-tool > "${WORK}/counts"
check "generated SBOM is re-rooted on the supplier" \
  "$(tr '\n' ' ' < "${WORK}/counts")$(jq -c '[.dependencies, [.components[].name]]' "${WORK}/out.json")" \
  'component-count=1 unidentified-count=0 [[{"ref":"supplier-delivery","dependsOn":["2-zlib"]}],["zlib"]]'

# A delivered SBOM keeps the vendor's component, and a vendor-set origin is replaced.
jq '.metadata = {component: {type: "application", name: "vendor-app"}, properties: [{name: "sparkgeo:sbom-origin", value: "generated-from-binary"}]}' \
  "${WORK}/in.json" > "${WORK}/delivered.json"
sbompy --input "${WORK}/delivered.json" --origin supplier-delivered > /dev/null
check "delivered SBOM: one origin, vendor component kept" \
  "$(jq -r '[([.metadata.properties[] | select(.name == "sparkgeo:sbom-origin")] | length), (.metadata.properties[] | select(.name == "sparkgeo:sbom-origin") | .value), .metadata.component.name] | join(" ")' "${WORK}/out.json")" \
  "1 supplier-delivered vendor-app"

# A CycloneDX 1.2 document has no metadata.properties: nothing is added, and the output still validates.
jq -n '{bomFormat: "CycloneDX", specVersion: "1.2", version: 1, components: [{type: "library", name: "zlib", version: "1.2.11"}]}' > "${WORK}/old.json"
status=0; sbompy --input "${WORK}/old.json" --origin supplier-delivered > /dev/null || status=$?
check "CycloneDX 1.2 passes without an origin property" "${status}/$(jq '.metadata.properties // [] | length' "${WORK}/out.json")/$(grep -c 'no metadata properties' "${WORK}/stderr")" "0/0/1"

# A component name with a newline cannot start a second workflow command.
jq '.components[1].name = "x\n::error::forged"' "${WORK}/in.json" > "${WORK}/inject.json"
sbompy --input "${WORK}/inject.json" --origin supplier-delivered > /dev/null
check "component names are escaped in workflow commands" "$(grep -c '^::error::forged' "${WORK}/stderr")/$(grep -c 'x%0A::error::forged' "${WORK}/stderr")" "0/1"

for bad in '{"bomFormat": "SPDX", "specVersion": "1.6"}' '{"bomFormat": "CycloneDX", "specVersion": "9.9"}' \
  '{"bomFormat": "CycloneDX", "specVersion": "1.1"}' 'SPDXVersion: SPDX-2.3' '[]'; do echo "${bad}" > "${WORK}/fmt.json"
  status=0; sbompy --input "${WORK}/fmt.json" --origin supplier-delivered > /dev/null || status=$?
  check "rejected: ${bad}" "${status}/$(grep -c -E 'not CycloneDX JSON|unsupported CycloneDX specVersion|is not JSON' "${WORK}/stderr")" "1/1"
done

jq '.components[0] |= del(.type)' "${WORK}/in.json" > "${WORK}/bad.json"
status=0; sbompy --input "${WORK}/bad.json" --origin supplier-delivered > /dev/null || status=$?
check "schema violation is rejected" "$(grep -c "fails the CycloneDX 1.6 schema" "${WORK}/stderr")/${status}" "1/1"

"${BIN}/python" -I "${HERE}/stub_dtrack.py" "${WORK}" > "${WORK}/port" &
STUB_PID=$!
for _ in $(seq 50); do [ -s "${WORK}/port" ] && break; sleep 0.1; done
URL="http://127.0.0.1:$(cat "${WORK}/port")"
upload() { DTRACK_URL="${URL}/" SUPPLIER=acme-geo-sdk VERSION=4.2.0 SBOM="${WORK}/in.json" bash "${ACTION}/upload.sh"; }
DTRACK_API_KEY=test-key PARENT=Suppliers VEX="${HERE}/fixtures/vendor.vex.cdx.json" upload > "${WORK}/upload.out" 2> "${WORK}/upload.log"
check "BOM upload request and output" \
  "$(jq -r '"\(.api_key) \(.body.projectName) \(.body.projectVersion) \(.body.parentName) \(.body.autoCreate) \(.body.bom | @base64d | fromjson | .components | length)"' "${WORK}/bom.json") $(cat "${WORK}/upload.out")" \
  "test-key acme-geo-sdk 4.2.0 Suppliers true 2 uploaded=true"
check "VEX waits for BOM processing (3 polls)" "$(cat "${WORK}/polls")" "3"
check "vendor VEX upload request" \
  "$(jq -r '"\(.api_key) \(.body.projectName) \(.body.projectVersion) \(.body.vex | @base64d | fromjson | .vulnerabilities[0] | "\(.id) \(.analysis.state)")"' "${WORK}/vex.json")" \
  "test-key acme-geo-sdk 4.2.0 CVE-2023-37920 in_triage"
check "vendor not_affected claim is kept in the detail" \
  "$(jq -r '.body.vex | @base64d | fromjson | .vulnerabilities[0].analysis.detail | startswith("Vendor VEX claim, not yet reviewed: not_affected (protected_by_mitigating_control)")' "${WORK}/vex.json")" "true"
VEX_TRUST=accept DTRACK_API_KEY=test-key PARENT=Suppliers VEX="${HERE}/fixtures/vendor.vex.cdx.json" upload > /dev/null 2>&1
check "vex-trust accept uploads the vendor state" "$(jq -r '.body.vex | @base64d | fromjson | .vulnerabilities[0].analysis.state' "${WORK}/vex.json")" "not_affected"

find "${WORK}" -name bom.json -delete
status=0; DTRACK_API_KEY=wrong PARENT=Suppliers upload > "${WORK}/upload.out" 2> "${WORK}/upload.log" || status=$?
check "a rejected key fails the upload" "${status}/$(grep -c 'HTTP 401' "${WORK}/upload.log")/$(grep -c uploaded "${WORK}/upload.out")" "1/1/0"
status=0; DTRACK_API_KEY=test-key PARENT=Missing upload > /dev/null 2> "${WORK}/upload.log" || status=$?
check "a missing parent project says how to fix it" "${status}/$(grep -c "create the parent project 'Missing'" "${WORK}/upload.log")" "1/1"
status=0; DTRACK_URL="http://dtrack.example.org" DTRACK_API_KEY=test-key SUPPLIER=a VERSION=1 PARENT=Suppliers SBOM="${WORK}/in.json" \
  bash "${ACTION}/upload.sh" > /dev/null 2> "${WORK}/upload.log" || status=$?
check "a plain-http URL is refused before the key is sent" "${status}/$(grep -c 'must start with https' "${WORK}/upload.log")" "1/1"
echo '{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}' > "${WORK}/openvex.json"
find "${WORK}" -name vex.json -delete
DTRACK_API_KEY=test-key PARENT=Suppliers VEX="${WORK}/openvex.json" upload > /dev/null 2> "${WORK}/upload.log"
check "OpenVEX is kept, not uploaded" "$(grep -c 'not CycloneDX VEX' "${WORK}/upload.log")/$([ -f "${WORK}/vex.json" ] && echo sent || echo kept)" "1/kept"

exit "${fail}"
