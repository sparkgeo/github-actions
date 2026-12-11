#!/usr/bin/env bash
# Checks reconcile.py (scope validation, targets and reconciliation) against recorded
# discovery outputs. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REC="${HERE}/../../.github/actions/easm/reconcile.py"
FIX="${HERE}/fixtures"
NOW="2026-10-07T03:00:00Z"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
q() { jq -r "$1" "${TMP}/out/findings.json"; }

ALLOW=(--allowed-domains "example.com, client.example")
echo "== check-scope: good scope passes, bad scope lists every problem"
python3 -I "${REC}" check-scope --scope "${FIX}/scope.json" "${ALLOW[@]}" || fail "good scope rejected"
set +e; python3 -I "${REC}" check-scope --scope "${FIX}/scope-bad.json" "${ALLOW[@]}" > "${TMP}/scope.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 1 ] || fail "bad scope rc ${rc}"
grep -qF "::error title=easm scope::" "${TMP}/scope.log" || fail "bad scope: no error annotations: $(cat "${TMP}/scope.log")"
for want in "domain example.com has no authorisation" "is not a hostname" "domain noowner.example has no owner" \
    "cidr 203.0.113.0/24 needs owner and authorisation" "cidr 198.51.100.0/24 needs owner and authorisation" \
    "known host www.example.com has no owner" "known host www.other.test is outside every scoped domain" \
    "known host notexample.com is outside every scoped domain" \
    "exclude entry 'Legacy.example.com' is not a lower-case hostname" "exclude entry 'old.example.com.' is not a lower-case hostname"; do
  grep -qF "${want}" "${TMP}/scope.log" || fail "bad scope: missing '${want}': $(cat "${TMP}/scope.log")"
done
set +e; python3 -I "${REC}" check-scope --scope "${TMP}/nope.json" "${ALLOW[@]}" > "${TMP}/scope.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -qF "does not exist" "${TMP}/scope.log"; } || fail "a missing scope file must fail (rc ${rc})"
echo '{"domains": [], "known_hosts": []}' > "${TMP}/empty-scope.json"
set +e; python3 -I "${REC}" check-scope --scope "${TMP}/empty-scope.json" "${ALLOW[@]}" > "${TMP}/scope.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -qF "no domains" "${TMP}/scope.log"; } || fail "a scope without domains must fail (rc ${rc})"
python3 -I "${REC}" check-scope --scope "${HERE}/../../docs/examples/easm-scope.json" --allowed-domains sparkgeo.com || fail "the example scope must pass its own check"

echo "== check-scope: the scope file cannot authorise a domain the protected allowlist does not name"
set +e; python3 -I "${REC}" check-scope --scope "${FIX}/scope.json" --allowed-domains example.com > "${TMP}/scope.log" 2>&1; rc=$?; set -e
{ [ "${rc}" -eq 1 ] && grep -qF "domain client.example is not under allowed-domains" "${TMP}/scope.log"; } || fail "a domain outside the allowlist must fail (rc ${rc}): $(cat "${TMP}/scope.log")"
for allowed in "" "com"; do
  set +e; python3 -I "${REC}" check-scope --scope "${FIX}/scope.json" --allowed-domains "${allowed}" > "${TMP}/scope.log" 2>&1; rc=$?; set -e
  [ "${rc}" -eq 1 ] || fail "allowed-domains '${allowed}' must fail closed (rc ${rc})"
done
python3 -I "${REC}" check-scope --scope "${FIX}/scope.json" --allowed-domains "client.example
example.com" > /dev/null || fail "a newline-separated allowlist naming both domains must pass"

echo "== pin: only hosts whose every address is public go on, pinned in a hosts block"
cat > "${TMP}/dnsx-pin.jsonl" <<'EOT'
{"host":"www.example.com","a":["8.8.8.8"],"aaaa":["2001:4860:4860::8888"]}
{"host":"rebind.example.com","a":["8.8.4.4","169.254.169.254"]}
{"host":"loop.example.com","a":["127.0.0.1"]}
{"host":"mapped.example.com","aaaa":["::ffff:10.0.0.1"]}
{"host":"shared.example.com","a":["100.64.0.1"]}
{"host":"mcast.example.com","a":["224.0.0.1"]}
{"host":"bogus.example.com","a":["8.8.8.8 evil.example.com"]}
{"host":"cname-only.example.com","cname":["x.example.net"]}
{"host":"evil.test","a":["1.1.1.1"]}
{"host":"donotscan.example.com","a":["1.1.1.1"]}
EOT
python3 -I "${REC}" pin --scope "${FIX}/scope.json" --dnsx "${TMP}/dnsx-pin.jsonl" --out "${TMP}/resolved.txt" \
  --hosts-file "${TMP}/pinned-hosts" > "${TMP}/pin.log"
[ "$(cat "${TMP}/resolved.txt")" = "www.example.com" ] || fail "pinned hosts: $(cat "${TMP}/resolved.txt")"
[ "$(cat "${TMP}/pinned-hosts")" = "2001:4860:4860::8888 www.example.com
8.8.8.8 www.example.com" ] || fail "hosts block: $(cat "${TMP}/pinned-hosts")"
grep -qF "6 hosts resolve to a non-public address and are not probed" "${TMP}/pin.log" || fail "pin notice: $(cat "${TMP}/pin.log")"
! grep -q 'example.com' "${TMP}/pin.log" || fail "the log must not name hosts"

echo "== targets: only hosts under a scoped domain, minus exclusions"
printf '%s\n' '*.example.com' 'x.example.com' 'example.com.evil.net' 'notexample.com' 'donotscan.example.com' 'WWW.Example.com.' > "${TMP}/crt.txt"
python3 -I "${REC}" targets --scope "${FIX}/scope.json" --register "${FIX}/assets.json" --hosts "${TMP}/crt.txt" \
  --hosts "${TMP}/missing.txt" --out "${TMP}/targets.txt" > "${TMP}/targets.log"
want_targets="api.example.com client.example example.com old.example.com tiles.example.com www.example.com x.example.com"
[ "$(tr '\n' ' ' < "${TMP}/targets.txt" | sed 's/ $//')" = "${want_targets}" ] || fail "targets: $(tr '\n' ' ' < "${TMP}/targets.txt")"
grep -qF "3 candidate hosts are outside the scoped domains" "${TMP}/targets.log" || fail "out-of-scope notice: $(cat "${TMP}/targets.log")"

echo "== reconcile with the register"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --register "${FIX}/assets.json" --dnsx "${FIX}/dnsx.jsonl" \
  --httpx "${FIX}/httpx.jsonl" --naabu "${FIX}/naabu.jsonl" --nuclei "${FIX}/nuclei.jsonl" --dnstwist "${FIX}/dnstwist.json" \
  --now "${NOW}" --out-dir "${TMP}/out" > "${TMP}/log"
# unknown: in scope and not expected. intra (exposure=internal) and untagged (no exposure) are not expected public;
# notexample.com is outside the scope and donotscan is excluded, whatever dnsx, httpx or naabu report
[ "$(q '[.findings[] | select(.kind == "unknown-asset") | .host] | join(",")')" = "intra.example.com,portal.client.example,staging-geoserver.example.com,untagged.example.com" ] || fail "unknown assets: $(q '[.findings[] | select(.kind == "unknown-asset") | .host]')"
[ "$(q '.findings[] | select(.kind == "unknown-asset" and .host == "staging-geoserver.example.com") | .ports | join(",")')" = "5432,8080" ] || fail "unknown asset ports merge httpx and naabu"
# expected: www, old (scope), api (register DNS record identifier, trailing dot stripped), tiles (exposure=public), app.other.test (DNS record outside the scope)
[ "$(q '.expected_public')" = "5" ] || fail "expected_public $(q '.expected_public')"
grep -qF '| api.example.com | team-api | sparkgeo/geo-api aws_route53_record.api |' "${TMP}/out/public-assets.md" || fail "api owner from register: $(cat "${TMP}/out/public-assets.md")"
grep -qF '| tiles.example.com | team-geo | sparkgeo/geo-api aws_apigatewayv2_domain_name.tiles (exposure=public) |' "${TMP}/out/public-assets.md" || fail "tiles via exposure=public"
grep -qF '| www.example.com | team-platform | scope.known_hosts | 443 |' "${TMP}/out/public-assets.md" || fail "www from scope"
grep -qF '| staging-geoserver.example.com | (unknown) | discovered | 5432,8080 |' "${TMP}/out/public-assets.md" || fail "unknown host listed for attestation"
! grep -qE 'donotscan|notexample' "${TMP}/out/public-assets.md" "${TMP}/out/findings.json" || fail "excluded and out-of-scope hosts must not appear"
# retired: old.example.com is expected, and dnsx writes no line for a name that does not resolve; app.other.test is not scanned
[ "$(q '[.findings[] | select(.kind == "retired-candidate") | .host] | join(",")')" = "old.example.com" ] || fail "retired: $(q '[.findings[] | select(.kind == "retired-candidate") | .host]')"
grep -qF '| old.example.com | team-platform | scope.known_hosts |' "${TMP}/out/retired-candidates.md" || fail "retired-candidates.md"
# takeover: dangling CNAME with no A
[ "$(q '.findings[] | select(.kind == "takeover-candidate") | .host')" = "dangling.example.com" ] || fail "takeover candidate"
# nuclei: one finding per template and host; host:port matches keep the host; excluded and out-of-scope hosts dropped
[ "$(q '[.findings[] | select(.kind == "nuclei") | "\(.template)@\(.host)"] | join(",")')" = "geoserver-default-login@staging-geoserver.example.com,tls-version@www.example.com" ] || fail "nuclei findings: $(q '[.findings[] | select(.kind == "nuclei") | .template]')"
[ "$(q '.findings[] | select(.template == "geoserver-default-login") | .severity')" = "high" ] || fail "nuclei severity"
# lookalike: registered ones only, original excluded
[ "$(q '[.findings[] | select(.kind == "lookalike-domain") | .host] | join(",")')" = "examp1e.com,examplea.com" ] || fail "lookalikes: $(q '[.findings[] | select(.kind == "lookalike-domain") | .host]')"
# ordering: severity then kind
{ [ "$(q '.findings[0].kind')" = "nuclei" ] && [ "$(q '.findings[0].severity')" = "high" ]; } || fail "first finding should be a high nuclei finding (kind order within high: nuclei < takeover < unknown)"
[ "$(q '.counts | "\(.["unknown-asset"]) \(.["takeover-candidate"]) \(.nuclei) \(.["lookalike-domain"]) \(.["retired-candidate"])"')" = "4 1 2 2 1" ] || fail "counts $(q '.counts')"
[ "$(q '.live_hosts')" = "7" ] || fail "live hosts $(q '.live_hosts')"
[ "$(q '.inventory_review')" = "true" ] || fail "4 unknown is over the threshold of 3"
[ "$(q '.degraded | length')" = "0" ] || fail "no --status: not degraded"
grep -q '^## External attack surface: 7 live hosts, 4 unknown' "${TMP}/out/summary.md" || fail "summary heading: $(head -1 "${TMP}/out/summary.md")"
grep -q 'inventory review' "${TMP}/out/summary.md" || fail "summary flags the review"
! grep -q 'example.com' "${TMP}/out/summary.md" || fail "the summary (also the job summary) must not name hosts"
grep -q 'staging-geoserver.example.com' "${TMP}/out/unknown-assets.md" || fail "unknown-assets.md"

echo "== threshold: equal to the threshold is not a review"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --register "${FIX}/assets.json" --dnsx "${FIX}/dnsx.jsonl" \
  --httpx "${FIX}/httpx.jsonl" --unknown-threshold 4 --now "${NOW}" --out-dir "${TMP}/out" > /dev/null
[ "$(q '.inventory_review')" = "false" ] || fail "4 unknown at threshold 4"

echo "== without the register: only scope.known_hosts are expected"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --dnsx "${FIX}/dnsx.jsonl" --httpx "${FIX}/httpx.jsonl" \
  --now "${NOW}" --out-dir "${TMP}/out" > /dev/null
[ "$(q '.expected_public')" = "2" ] || fail "expected without register"
[ "$(q '[.findings[] | select(.kind == "unknown-asset") | .host] | join(",")')" = "api.example.com,intra.example.com,portal.client.example,staging-geoserver.example.com,tiles.example.com,untagged.example.com" ] || fail "register hosts become unknown without the register"

echo "== tool status: a failed or timed-out tool marks the run degraded"
echo '{"dnsx": {"rc": 0, "lines": 10}, "nuclei": {"rc": 124, "lines": 0}}' > "${TMP}/status.json"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --dnsx "${FIX}/dnsx.jsonl" --status "${TMP}/status.json" \
  --now "${NOW}" --out-dir "${TMP}/out" > /dev/null
[ "$(q '.degraded | join(";")')" = "tools failed or timed out: nuclei (exit 124)" ] || fail "degraded: $(q '.degraded')"
grep -qF 'Degraded run' "${TMP}/out/summary.md" || fail "summary shows the degraded run"
echo '{"dnsx": {"rc": 0, "lines": 0}}' > "${TMP}/status.json"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --status "${TMP}/status.json" --now "${NOW}" --out-dir "${TMP}/out" > /dev/null
[ "$(q '.degraded | join(";")')" = "no target answered" ] || fail "no answers: $(q '.degraded')"

echo "== missing inputs are tolerated"
python3 -I "${REC}" reconcile --scope "${FIX}/scope.json" --now "${NOW}" --out-dir "${TMP}/out" > /dev/null
{ [ "$(q '.findings | map(select(.kind != "retired-candidate")) | length')" = "0" ] && [ "$(q '.live_hosts')" = "0" ]; } || fail "empty run"

echo "all easm checks passed"
