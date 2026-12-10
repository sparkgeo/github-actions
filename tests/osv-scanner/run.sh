#!/usr/bin/env bash
# Checks the shared severity gate (format osv-json, issue #79) on recorded
# osv-scanner 2.4.0 JSON:
# flatmap-stream@0.1.1 (MAL-2025-20690, no CVSS score, plus two 9.8 GHSAs)
# and minimist@1.2.0 (GHSA scores 5.6 and 9.8). A MAL-* advisory blocks on
# its own; an empty max_severity is read as 0, not a jq error. Also checks
# scan.sh's exit-code handling with a stub osv-scanner. Needs jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="${HERE}/../../.github/actions/severity-gate/gate.sh"
SCAN="${HERE}/../../.github/actions/osv-scanner/scan.sh"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
sgate() {  # <findings file> <severity> <fail-on-malicious, "" for unset>
  if [ -n "$3" ]; then
    FINDINGS_FILE="$1" FORMAT=osv-json FAIL_ON="$2" FAIL_ON_MALICIOUS="$3" GITHUB_OUTPUT=/dev/null bash "${GATE}"
  else
    FINDINGS_FILE="$1" FORMAT=osv-json FAIL_ON="$2" GITHUB_OUTPUT=/dev/null bash "${GATE}"
  fi
}
gate() {  # <name> <fixture> <severity> <fail-on-malicious>; sets rc
  set +e
  FINDINGS_FILE="${FIX}/$2" FORMAT=osv-json FAIL_ON="$3" FAIL_ON_MALICIOUS="$4" GITHUB_OUTPUT=/dev/null \
    bash "${GATE}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}

echo "== MAL-* only: no CVSS score, blocks at critical"
gate mal osv-mal-only.json critical true
[ "${rc}" -eq 1 ] || fail "mal rc ${rc}: $(cat "${TMP}/mal.log")"
grep -q '^::error title=severity-gate (malicious)::flatmap-stream: MAL-2025-20690 is an OpenSSF malicious-package report' "${TMP}/mal.log" || fail "malicious annotation: $(cat "${TMP}/mal.log")"
grep -q 'Highest CVSS severity found: 0 (none)' "${TMP}/mal.log" || fail "empty score is 0"
grep -q 'malicious-package advisories: 1$' "${TMP}/mal.log" || fail "mal count"

echo "== MAL-* only with fail-on-malicious false: reported, passes"
gate malok osv-mal-only.json critical false
[ "${rc}" -eq 0 ] || fail "malok rc ${rc}: $(cat "${TMP}/malok.log")"
grep -q '::error title=severity-gate (malicious)::flatmap-stream' "${TMP}/malok.log" || fail "still annotated"

echo "== CVE only: 9.8 blocks at critical; a medium-only scan below threshold passes"
gate cve osv-cve-only.json critical true
[ "${rc}" -eq 1 ] || fail "cve rc ${rc}"
grep -q '^::error title=severity-gate::minimist: GHSA-vh95-rmgr-6w4m,GHSA-xvch-5gv4-984h (max CVSS 9.8)$' "${TMP}/cve.log" || fail "cve annotation: $(cat "${TMP}/cve.log")"
grep -q "^::error title=severity-gate::findings at or above 'critical' severity (CVSS 9.8)" "${TMP}/cve.log" || fail "cve gate"
jq '.results[].packages[].groups |= map(select(.max_severity == "5.6"))' "${FIX}/osv-cve-only.json" > "${TMP}/medium.json"
set +e; FINDINGS_FILE="${TMP}/medium.json" FORMAT=osv-json FAIL_ON=high GITHUB_OUTPUT=/dev/null bash "${GATE}" > "${TMP}/medium.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "5.6 below high must pass: $(cat "${TMP}/medium.log")"

echo "== no CVSS score: the CRITICAL label blocks at critical; no label scores 0"
jq '(.results[].packages[].groups[] | select(.max_severity == "9.8") | .max_severity) = ""' "${FIX}/osv-cve-only.json" > "${TMP}/label.json"
set +e; sgate "${TMP}/label.json" critical true > "${TMP}/label.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 1 ] || fail "CRITICAL label must block: $(cat "${TMP}/label.log")"
grep -q '^::error title=severity-gate::minimist: .* (max CVSS 9.0)$' "${TMP}/label.log" || fail "label annotation: $(cat "${TMP}/label.log")"
jq '(.results[].packages[].groups[].max_severity) = "" | del(.results[].packages[].vulnerabilities[].database_specific.severity)' "${FIX}/osv-cve-only.json" > "${TMP}/nolabel.json"
set +e; sgate "${TMP}/nolabel.json" low true > "${TMP}/nolabel.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "no score and no label scores 0: $(cat "${TMP}/nolabel.log")"
grep -q '^::warning title=severity-gate::minimist: .* (score 0: no CVSS score, or a label that never blocks; review by hand)$' "${TMP}/nolabel.log" || fail "unscored warning: $(cat "${TMP}/nolabel.log")"

echo "== fail-on-malicious: case-insensitive, anything else is an error"
gate malcase osv-mal-only.json critical True
[ "${rc}" -eq 1 ] || fail "True must block: $(cat "${TMP}/malcase.log")"
gate malbad osv-mal-only.json critical yes
[ "${rc}" -eq 1 ] || fail "yes must fail: $(cat "${TMP}/malbad.log")"
grep -q "invalid fail-on-malicious 'yes'" "${TMP}/malbad.log" || fail "yes must be named: $(cat "${TMP}/malbad.log")"

echo "== a package name with a newline cannot start a workflow command"
jq '.results[].packages[0].package.name = "evil\n::add-mask::x"' "${FIX}/osv-cve-only.json" > "${TMP}/inject.json"
set +e; sgate "${TMP}/inject.json" critical true > "${TMP}/inject.log" 2>&1; set -e
grep -q '^::add-mask::' "${TMP}/inject.log" && fail "injected command: $(cat "${TMP}/inject.log")"
grep -q '^::error title=severity-gate::evil%0A::add-mask::x: ' "${TMP}/inject.log" || fail "escaped name: $(cat "${TMP}/inject.log")"

echo "== both: one malicious error annotation, one warning, two gate errors"
gate both osv-mal-and-cve.json critical true
[ "${rc}" -eq 1 ] || fail "both rc ${rc}"
[ "$(grep -c '^::error title=severity-gate (malicious)::' "${TMP}/both.log")" = "1" ] || fail "one malicious package"
[ "$(grep -c '^::error title=severity-gate::[^ ]*: .* (max CVSS ' "${TMP}/both.log")" = "1" ] || fail "one package at or above the threshold"
grep -q '^::error title=severity-gate::1 malicious-package advisory' "${TMP}/both.log" || fail "malicious gate fires"
grep -q "^::error title=severity-gate::findings at or above 'critical'" "${TMP}/both.log" || fail "severity gate fires"
grep -q '^::error title=severity-gate (malicious)::flatmap-stream: MAL-' "${TMP}/both.log" || fail "malicious line names flatmap-stream"
grep -q '^::error title=severity-gate::minimist: .* (max CVSS 9.8)$' "${TMP}/both.log" || fail "minimist line keeps its own score"

echo "== fail-on-malicious false still applies the severity gate; omitted means true"
gate bothok osv-mal-and-cve.json critical false
[ "${rc}" -eq 1 ] || fail "bothok rc ${rc}"
grep -q '^::error title=severity-gate::1 malicious-package' "${TMP}/bothok.log" && fail "malicious gate must not fire: $(cat "${TMP}/bothok.log")"
grep -q "^::error title=severity-gate::findings at or above" "${TMP}/bothok.log" || fail "severity gate only: $(cat "${TMP}/bothok.log")"
set +e; sgate "${FIX}/osv-mal-only.json" critical "" > "${TMP}/default.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 1 ] || fail "omitted fail-on-malicious must block: $(cat "${TMP}/default.log")"

echo "== thresholds: each level blocks at its boundary and passes just below"
one() {  # <score> -> one-package osv JSON
  jq --arg s "$1" '.results[0].packages = [.results[0].packages[0] | .groups = [.groups[0] | .max_severity = $s]]' "${FIX}/osv-cve-only.json"
}
while read -r level score want; do
  one "${score}" > "${TMP}/t.json"
  set +e; sgate "${TMP}/t.json" "${level}" true > "${TMP}/t.log" 2>&1; rc=$?; set -e
  [ "${rc}" -eq "${want}" ] || fail "${level} at ${score}: rc ${rc}, want ${want}: $(cat "${TMP}/t.log")"
done <<'CASES'
critical 9.0 1
critical 8.9 0
high 7.0 1
high 6.9 0
medium 4.0 1
medium 3.9 0
low 0.1 1
low 0.0 0
moderate 4.0 1
moderate 3.9 0
none 10.0 0
CASES
gate bogus osv-cve-only.json bogus true
[ "${rc}" -eq 1 ] || fail "bogus level must fail"
grep -q "invalid fail-on-severity 'bogus'" "${TMP}/bogus.log" || fail "bogus level named"

echo "== unparsable scan output fails closed"
printf '\n' > "${TMP}/blank.json"
echo 'not json' > "${TMP}/notjson.json"
jq '.results[0].packages[0].groups[0].max_severity = "abc"' "${FIX}/osv-cve-only.json" > "${TMP}/abc.json"
for f in blank notjson abc missing; do
  set +e; sgate "${TMP}/${f}.json" none true > "${TMP}/${f}.log" 2>&1; rc=$?; set -e
  [ "${rc}" -ne 0 ] || fail "${f} input must fail even at none: $(cat "${TMP}/${f}.log")"
done
set +e; FINDINGS_FILE="${FIX}/osv-cve-only.json" FORMAT=bogus FAIL_ON=critical GITHUB_OUTPUT=/dev/null bash "${GATE}" > "${TMP}/fmt.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 1 ] || fail "unknown format rc ${rc}"
grep -q "unknown findings format 'bogus'" "${TMP}/fmt.log" || fail "unknown format named: $(cat "${TMP}/fmt.log")"

echo "== none: MAL-* still blocks unless fail-on-malicious is false"
gate malnone osv-mal-only.json none true
[ "${rc}" -eq 1 ] || fail "MAL-* at none must block: $(cat "${TMP}/malnone.log")"
gate malnoneok osv-mal-only.json none false
[ "${rc}" -eq 0 ] || fail "MAL-* at none with fail-on-malicious false passes: $(cat "${TMP}/malnoneok.log")"

echo "== outputs"
set +e; FINDINGS_FILE="${FIX}/osv-mal-and-cve.json" FORMAT=osv-json FAIL_ON=critical GITHUB_OUTPUT="${TMP}/out" bash "${GATE}" > /dev/null 2>&1; set -e
grep -qx 'max-score=9.8' "${TMP}/out" || fail "max-score: $(cat "${TMP}/out")"
grep -qx 'max-severity=critical' "${TMP}/out" || fail "max-severity: $(cat "${TMP}/out")"
grep -qx 'malicious-count=1' "${TMP}/out" || fail "malicious-count: $(cat "${TMP}/out")"

echo "== severity labels: each one scores at its threshold, case ignored"
while read -r label want; do
  jq --arg l "${label}" '(.results[].packages[].groups[].max_severity) = "" | (.results[].packages[].vulnerabilities[].database_specific.severity) = $l' "${FIX}/osv-cve-only.json" > "${TMP}/lbl.json"
  : > "${TMP}/lbl.out"
  set +e; FINDINGS_FILE="${TMP}/lbl.json" FORMAT=osv-json FAIL_ON=none GITHUB_OUTPUT="${TMP}/lbl.out" bash "${GATE}" > /dev/null 2>&1; set -e
  grep -qx "max-score=${want}" "${TMP}/lbl.out" || fail "label ${label}: $(cat "${TMP}/lbl.out")"
done <<'LABELS'
HIGH 7.0
MODERATE 4.0
medium 4.0
LOW 0.1
LABELS

echo "== TOOL names the annotation title; odd characters are dropped"
set +e; TOOL=osv-scanner sgate "${FIX}/osv-cve-only.json" critical true > "${TMP}/tool.log" 2>&1; set -e
grep -q '^::error title=osv-scanner::minimist: ' "${TMP}/tool.log" || fail "TOOL title: $(cat "${TMP}/tool.log")"
set +e; TOOL=$'x::y\n%z,w' sgate "${FIX}/osv-cve-only.json" critical true > "${TMP}/tool2.log" 2>&1; set -e
grep -q '^::error title=xyzw::minimist: ' "${TMP}/tool2.log" || fail "TOOL sanitised: $(cat "${TMP}/tool2.log")"

echo "== scan.sh: exit codes from a stub osv-scanner"
stub() {  # <exit code> <write output: yes|no>
  cat > "${TMP}/osv" <<STUB
#!/usr/bin/env bash
out=""; while [ \$# -gt 0 ]; do [ "\$1" = --output-file ] && out="\$2"; shift; done
[ "$2" = yes ] && echo '{"results":[]}' > "\$out"
exit $1
STUB
  chmod +x "${TMP}/osv"
}
scan() {  # <dir>; sets rc, writes scan.log and scan.out
  : > "${TMP}/scan.out"
  set +e; GITHUB_OUTPUT="${TMP}/scan.out" bash "${SCAN}" "${TMP}/osv" "$1" "${TMP}" > "${TMP}/scan.log" 2>&1; rc=$?; set -e
}
mkdir -p "${TMP}/repo"
stub 1 yes; scan "${TMP}/repo"
[ "${rc}" -eq 0 ] || fail "exit 1 with output continues: $(cat "${TMP}/scan.log")"
grep -q "^sarif=${TMP}/osv.sarif$" "${TMP}/scan.out" || fail "exit 1 with output continues: $(cat "${TMP}/scan.log")"
grep -q '^scanned=true$' "${TMP}/scan.out" || fail "a scan with output is scanned=true"
stub 128 no; scan "${TMP}/repo"
[ "${rc}" -eq 0 ] || fail "128 continues: $(cat "${TMP}/scan.log")"
grep -q '^::warning title=osv-scanner::no package sources found' "${TMP}/scan.log" || fail "128 warns"
grep -q '^sarif=$' "${TMP}/scan.out" || fail "128 skips SARIF"
[ "$(cat "${TMP}/osv.json")" = '{"results":[]}' ] || fail "128 writes an empty result"
grep -q '^scanned=false$' "${TMP}/scan.out" || fail "128 is scanned=false (DefectDojo must not import it)"
stub 1 no; scan "${TMP}/repo"
[ "${rc}" -ne 0 ] || fail "exit 1 with no output must fail"
stub 2 no; scan "${TMP}/repo"
[ "${rc}" -ne 0 ] || fail "exit 2 must fail: $(cat "${TMP}/scan.log")"
grep -q 'scan failed with exit code 2' "${TMP}/scan.log" || fail "exit 2 must fail: $(cat "${TMP}/scan.log")"
stub 0 yes; scan "${TMP}/missing"
[ "${rc}" -ne 0 ] || fail "missing directory must fail"
grep -q "directory '${TMP}/missing' does not exist" "${TMP}/scan.log" || fail "missing directory must fail"

echo "== no results"
echo '{"results":[]}' > "${TMP}/empty.json"
set +e; FINDINGS_FILE="${TMP}/empty.json" FORMAT=osv-json FAIL_ON=critical GITHUB_OUTPUT=/dev/null bash "${GATE}" > "${TMP}/empty.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 0 ] || fail "empty rc ${rc}"

echo "all osv-scanner gate checks passed"
