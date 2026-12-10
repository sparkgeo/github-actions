#!/usr/bin/env bash
# virtual-patch.sh (issue #276) without nuclei: input checks, template
# selection, the template-sha256 binding and every refusal on
# fixtures/templates, and the payload-file path end to end against
# fixtures/stub.py (origins on 127.0.0.2, edges on 127.0.0.1, so the hosts
# differ). The nuclei template path runs in ci.yml against a ModSecurity + CRS
# edge. Needs python3, curl, jq.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VP="${HERE}/../../.github/actions/nuclei/virtual-patch.sh"
F="${HERE}/fixtures"
T="${F}/templates/http/cves/2000"
WORK="$(mktemp -d)"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; find "${WORK}" -delete' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1"; echo "  expected: $3"; echo "  got:      $2"; fail=1; fi; }

# Ports from the environment so a busy port can be moved; defaults are unlikely to clash.
B="${VP_TEST_PORT:-18181}"
stub() { # name port mode bind
  python3 -I "${F}/stub.py" "$2" "$3" "$4" & pids+=("$!")
  printf -v "$1" 'http://%s:%s' "$4" "$2"
}
stub ORIGIN "${B}" vulnerable 127.0.0.2
stub OPEN_EDGE $((B + 1)) vulnerable 127.0.0.1
stub WAF $((B + 2)) waf 127.0.0.1
stub PATCHED_ORIGIN $((B + 3)) patched 127.0.0.2
stub PATCHED_EDGE $((B + 4)) patched 127.0.0.1
stub LEAKY_EDGE $((B + 5)) leaky 127.0.0.1
stub BLOCKALL_EDGE $((B + 6)) blockall 127.0.0.1
stub DOWN_ORIGIN $((B + 7)) error 127.0.0.2
# shellcheck disable=SC2153 # set by stub() through printf -v
for u in "${ORIGIN}" "${OPEN_EDGE}" "${WAF}" "${PATCHED_ORIGIN}" "${PATCHED_EDGE}" "${LEAKY_EDGE}" "${BLOCKALL_EDGE}" "${DOWN_ORIGIN}"; do
  up=false
  for _ in $(seq 50); do curl -s -o /dev/null "${u}/" && { up=true; break; }; sleep 0.1; done
  [ "${up}" = true ] || { echo "FAIL: stub ${u} did not start"; exit 1; }
done

# vp CVE ORIGIN EDGE [VAR=value ...]: run with a fresh OUT_DIR; sets status,
# verdict, msg (from the evidence file) and checks that the evidence and the
# verdict output agree, on every exit path.
vp() {
  local cve="$1" origin="$2" edge="$3"; shift 3
  rm -rf "${WORK}/out"; mkdir -p "${WORK}/out"; : > "${WORK}/gh_output"; : > "${WORK}/summary"
  status=0
  env -i PATH="${PATH}" HOME="${HOME}" CVE="${cve}" ORIGIN_URL="${origin}" EDGE_URL="${edge}" \
    BLOCK_STATUS=403 TEMPLATES_DIR="${F}/templates" TEMPLATES_VERSION=fixture OUT_DIR="${WORK}/out" \
    CALLER_DIR="${F}" GITHUB_OUTPUT="${WORK}/gh_output" GITHUB_STEP_SUMMARY="${WORK}/summary" "$@" \
    bash "${VP}" > "${WORK}/log" 2>&1 || status=$?
  verdict="$(sed -n 's/^verdict=//p' "${WORK}/gh_output")"
  EV="$(find "${WORK}/out" -maxdepth 1 -name 'virtual-patch-*.json' | head -n 1)"
  msg="$( [ -n "${EV}" ] && jq -r .message "${EV}")"
  if [ -z "${EV}" ] || [ "$(jq -r .verdict "${EV}")" != "${verdict}" ] || [ -z "${verdict}" ]; then
    echo "FAIL: ${cve}: evidence and verdict output disagree or are missing"; cat "${WORK}/log"; fail=1
  fi
}
ev() { jq -r "$1" "${EV}"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
refused() { # CVE expected-reason [VAR=value ...]
  local cve="$1" reason="$2"; shift 2
  vp "${cve}" "${ORIGIN}" "${WAF}" TEMPLATE_SHA256="$(sha "${T}/${cve}.yaml")" "$@"
  check "${cve} refused: ${reason}" "${status}/${verdict}/${msg}" "1/refused/template http/cves/2000/${cve}.yaml was not run: ${reason}"
}

# Inputs
vp CVE-2026-1 "${ORIGIN}" "${WAF}"
check "a malformed CVE id" "${status}/${verdict}/${msg}/${EV##*/}" "1/invalid-input/cve must look like CVE-2026-12345, got 'CVE-2026-1'/virtual-patch-invalid-cve.json"
vp cve-2000-0001 "${ORIGIN}" "${WAF}"
check "a lower-case CVE id is not matched loosely" "${status}/${verdict}" "1/invalid-input"
vp CVE-2026-12345 "ftp://x" "${WAF}"
check "a non-http origin-url" "${status}/${verdict}/${msg}" "1/invalid-input/origin-url must be an http:// or https:// URL"
vp CVE-2026-12345 "${ORIGIN}" "${WAF}" BLOCK_STATUS=403,abc
check "a block-status that is not a code" "${status}/${verdict}/${msg}" "1/invalid-input/block-status 'abc' is not an HTTP status code"
vp CVE-2026-12345 "${ORIGIN}" "${WAF}" PAYLOAD_MATCH='('
check "a payload-match that is not a regex" "${status}/${verdict}/${msg}" "1/invalid-input/payload-match is not a valid extended regex"
vp CVE-2026-12345 "http://127.0.0.1:8081/a" "http://User@127.0.0.1.:8080/"
check "origin and edge on one host are refused" "${status}/${verdict}/${msg}" "1/refused/origin-url and edge-url have the same host (127.0.0.1): origin-url must be a staging or other non-production deployment, never production behind a detect-only WAF"
vp CVE-2026-12345 "${ORIGIN}" "${WAF}" TEMPLATES_DIR="${WORK}/none"
check "a missing templates tree is a tool-error" "${status}/${verdict}/${msg}" "1/tool-error/the nuclei-templates release is not installed (TEMPLATES_DIR '${WORK}/none')"

# Template path: the reviewed-SHA binding
vp CVE-2000-0021 "${ORIGIN}" "${WAF}"
check "a template without template-sha256" "${status}/${verdict}/${msg}/$(ev .check.sha256)" "1/template-not-reviewed/template http/cves/2000/CVE-2000-0021.yaml was not run: read it (nuclei-templates fixture), then set template-sha256 to its SHA-256 (in the evidence file)/$(sha "${T}/CVE-2000-0021.yaml")"
vp CVE-2000-0021 "${ORIGIN}" "${WAF}" TEMPLATE_SHA256="$(sha "${T}/CVE-2000-0001.yaml")"
check "a template with another file's SHA-256" "${status}/${verdict}/${msg}" "1/template-not-reviewed/template http/cves/2000/CVE-2000-0021.yaml was not run: its SHA-256 is $(sha "${T}/CVE-2000-0021.yaml"), not the reviewed $(sha "${T}/CVE-2000-0001.yaml")"
for cve in CVE-2000-0021 CVE-2000-0022 CVE-2000-0011; do
  vp "${cve}" "${ORIGIN}" "${WAF}" TEMPLATE_SHA256="$(sha "${T}/${cve}.yaml" | tr a-f A-F)"
  check "${cve} passes every gate and stops only at the missing nuclei" "${status}/${verdict}/${msg}" "1/tool-error/nuclei is not installed (NUCLEI '')"
done
vp CVE-2000-0005 "${ORIGIN}" "${WAF}"
check "two templates with one id" "${status}/${verdict}/${msg}" "1/tool-error/more than one template has id CVE-2000-0005: http/cves/2000/CVE-2000-0005-copy.yaml http/cves/2000/CVE-2000-0005.yaml"

# Template path: one fixture per refusal, each an exact message
refused CVE-2000-0001 "it is tagged intrusive"
refused CVE-2000-0017 "it is tagged smuggling"
refused CVE-2000-0002 "it sends a POST request (set approved-non-get after reviewing it)"
vp CVE-2000-0002 "${ORIGIN}" "${WAF}" TEMPLATE_SHA256="$(sha "${T}/CVE-2000-0002.yaml")" APPROVED_NON_GET=true
check "an approved POST template passes the gate" "${status}/${verdict}" "1/tool-error"
refused CVE-2000-0003 "it sends 2 requests; only single-request templates run (use payload-file)"
refused CVE-2000-0020 "it sends 2 requests; only single-request templates run (use payload-file)"
refused CVE-2000-0014 "it has 2 request blocks; only single-request templates run (use payload-file)"
refused CVE-2000-0006 "it has a raw request whose request line could not be read"
refused CVE-2000-0007 "it uses a protocol or flow other than plain HTTP"
refused CVE-2000-0008 "it is a fuzzing template"
refused CVE-2000-0009 "it sets unsafe: true (raw socket requests, such as request smuggling)"
refused CVE-2000-0010 "it needs interactsh (out-of-band interaction), which is off here; use payload-file"
refused CVE-2000-0012 "its method ({{method}}) is not a literal method"
refused CVE-2000-0013 "it has a raw request that is not a | block"
refused CVE-2000-0015 "it does not declare max-request: 1; only single-request templates run (use payload-file)"
refused CVE-2000-0016 "it uses payloads, which can send more than one request or leave edge-url"
refused CVE-2000-0018 "it compares versions instead of sending the exploit; use payload-file"
refused CVE-2000-0019 "it has a path that does not start with {{BaseURL}} or {{RootURL}}"
mkdir -p "${WORK}/tpl/network"; cp "${F}/templates/network/CVE-2000-0004.yaml" "${WORK}/tpl/network/"
vp CVE-2000-0004 "${ORIGIN}" "${WAF}" TEMPLATES_DIR="${WORK}/tpl" TEMPLATE_SHA256="$(sha "${WORK}/tpl/network/CVE-2000-0004.yaml")"
check "a code-only template" "${status}/${verdict}/${msg}" "1/refused/template network/CVE-2000-0004.yaml was not run: it has no HTTP requests"

vp CVE-2099-0001 "${ORIGIN}" "${WAF}"
check "no template and no payload" "${status}/${verdict}/${msg}/$(ev .check.kind)" "1/no-check/no nuclei-templates check for CVE-2099-0001 yet; supply payload-file (nuclei-templates fixture)/"

# Payload path, end to end against the stubs
G=(PAYLOAD_FILE=payload-get.http PAYLOAD_MATCH='root:.*:0:0:')
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" "${G[@]}"
check "payload: origin matches, edge blocks" "${status}/${verdict}/${msg}" "0/blocked/virtual patch blocks CVE-2008-6222: the check matches the origin (200) and the edge answered 403"
check "payload evidence" "$(ev '[.check.kind, .check.id, .check.sha256, .origin."control-status", .origin.status, .origin.matched, .edge."control-status", .edge.status, .edge.matched, ."insecure-tls"]|map(tostring)|join(" ")')" \
  "payload-file payload-get.http $(sha "${F}/payload-get.http") 200 200 true 200 403 false false"
# shellcheck disable=SC2016 # the backticks are literal Markdown
check "job summary" "$(grep -c '^| \*\*blocked\*\* | payload-file `payload-get.http` | 200 | true | 200 | 403 | false |$' "${WORK}/summary")" "1"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" "${G[@]}" BLOCK_MARKER='--blocked--'
check "payload: a block marker that starts with -" "${status}/${verdict}/$(ev '.edge."marker-matched"')" "0/blocked/true"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" "${G[@]}" BLOCK_MARKER='Access denied by Cloudflare'
check "payload: a missing block marker" "${status}/${verdict}/${msg}/$(ev '.edge."marker-matched"')" "1/not-blocked/virtual patch does not block CVE-2008-6222: the edge response (403) does not carry the block marker/false"
vp CVE-2008-6222 "${ORIGIN}" "${OPEN_EDGE}" "${G[@]}"
check "payload: an unprotected edge" "${status}/${verdict}/${msg}" "1/not-blocked/virtual patch does not block CVE-2008-6222: the check matches through the edge (status 200)"
vp CVE-2008-6222 "${ORIGIN}" "${LEAKY_EDGE}" "${G[@]}"
check "payload: a 403 that still carries the exploit result" "${status}/${verdict}/${msg}" "1/not-blocked/virtual patch does not block CVE-2008-6222: the check matches through the edge (status 403)"
vp CVE-2008-6222 "${ORIGIN}" "${PATCHED_EDGE}" "${G[@]}"
check "payload: a 404 at the edge" "${status}/${verdict}/${msg}" "1/not-blocked/virtual patch does not block CVE-2008-6222: the edge answered 404, not a block status (403)"
vp CVE-2008-6222 "${ORIGIN}" "${PATCHED_EDGE}" "${G[@]}" BLOCK_STATUS='403, 404'
check "payload: block-status takes several codes" "${status}/${verdict}" "0/blocked"
vp CVE-2008-6222 "${ORIGIN}" "${BLOCKALL_EDGE}" "${G[@]}"
check "payload: an edge that blocks everything" "${status}/${verdict}/${msg}/$(ev '.origin.status')" "1/edge-blocks-everything/the edge answered the control request (GET edge-url, no payload) with 403, a block status: it blocks the runner, not the CVE, so a block of the check would prove nothing/null"
vp CVE-2008-6222 "${PATCHED_ORIGIN}" "${WAF}" "${G[@]}"
check "payload: origin no longer matches" "${status}/${verdict}/${msg}/$(ev .edge.status)" "1/origin-not-vulnerable/the payload-file check does not match the origin (it answered 404): if this virtual patch was verified before, the patch landed: remove the virtual patch rule; otherwise the check does not reproduce CVE-2008-6222 on the origin, so the edge result would prove nothing/null"
vp CVE-2008-6222 "${DOWN_ORIGIN}" "${WAF}" "${G[@]}"
check "payload: an origin answering 503" "${status}/${verdict}/${msg}" "1/origin-error/the origin answered the payload-file check with 503: the origin run is inconclusive; check the origin, the virtual patch rule stays"
vp CVE-2008-6222 "http://127.0.0.2:1" "${WAF}" "${G[@]}"
check "payload: an origin that does not answer" "${status}/${verdict}/${msg%%:*}" "1/origin-error/origin-url does not answer from the runner"
vp CVE-2008-6222 "${ORIGIN}" "http://127.0.0.1:1" "${G[@]}"
check "payload: an edge that does not answer" "${status}/${verdict}/${msg%%:*}" "1/edge-error/edge-url does not answer from the runner"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" PAYLOAD_FILE=payload-gzip.http PAYLOAD_MATCH='root:.*:0:0:'
check "payload: a copied Accept-Encoding still gives a readable body" "${status}/${verdict}" "0/blocked"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" PAYLOAD_FILE=payload-head.http PAYLOAD_MATCH='^HTTP/[0-9.]+ 200'
check "payload: HEAD completes" "${status}/${verdict}/$(ev .edge.status)" "0/blocked/403"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" PAYLOAD_FILE=payload-get.http
check "payload-file without payload-match" "${status}/${verdict}/${msg}" "1/invalid-input/payload-file needs payload-match: the regex a vulnerable response matches"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" PAYLOAD_FILE=../fixtures/payload-get.http PAYLOAD_MATCH=x
check "payload-file outside the calling repo" "${status}/${verdict}/${msg}" "1/invalid-input/payload-file must be a path inside the calling repo"
P=(PAYLOAD_FILE=payload-post.http PAYLOAD_MATCH='root:.*:0:0:')
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" "${P[@]}"
check "payload: a POST without approval" "${status}/${verdict}/${msg}" "1/refused/payload-file was not run: it sends a POST request (set approved-non-get after reviewing it)"
vp CVE-2008-6222 "${ORIGIN}" "${WAF}" "${P[@]}" APPROVED_NON_GET=true
check "payload: an approved POST runs" "${status}/${verdict}" "0/blocked"

exit "${fail}"
