#!/usr/bin/env bash
# Virtual-patch verification (issue #276), run by dast-virtual-patch.yml.
#
# One single-request check for one CVE, sent twice: to the origin (staging,
# no WAF or WAF in detect-only mode), where it must match, and through the
# edge (the WAF), where it must not match and must get a block status. A pass
# at the edge alone could mean the check never matched anything. A control
# request (GET edge-url, no payload) first proves the edge does not block the
# runner outright.
#
# The check is the nuclei-templates template whose id is the CVE, run only
# when TEMPLATE_SHA256 is the SHA-256 of that file (the copy a reviewer read);
# when the pinned release has none, a reviewed raw HTTP request (PAYLOAD_FILE)
# with a regex (PAYLOAD_MATCH) that a vulnerable response matches.
#
# Environment:
#   CVE, ORIGIN_URL, EDGE_URL           required; origin and edge hosts must differ
#   BLOCK_STATUS                        comma-separated codes that count as blocked
#   BLOCK_MARKER                        optional regex the edge response must match
#   APPROVED_NON_GET                    true lets a reviewed non-GET/HEAD request run
#   INSECURE_TLS                        true skips TLS certificate checks (staging only)
#   TEMPLATE_SHA256                     SHA-256 of the reviewed template (template path)
#   PAYLOAD_FILE, PAYLOAD_MATCH         used only when no template exists; PAYLOAD_FILE
#                                       is relative to CALLER_DIR (default: PWD)
#   TEMPLATES_DIR, TEMPLATES_VERSION    the pinned nuclei-templates tree
#   NUCLEI                              the nuclei binary (template path only)
#   OUT_DIR                             evidence and responses go here
#
# Every run writes OUT_DIR/virtual-patch-<CVE>.json and the `verdict` output.
# Verdicts: blocked (exit 0); not-blocked, origin-not-vulnerable, origin-error,
# edge-error, edge-blocks-everything, no-check, refused, template-not-reviewed,
# invalid-input, tool-error (exit 1). See README.md, DAST Virtual Patch Verify.
set -euo pipefail

OUT_DIR="${OUT_DIR:?OUT_DIR must be set}"; mkdir -p "${OUT_DIR}"

err() { echo "::error title=virtual-patch::$1"; }

cve_name="invalid-cve"; kind=""; check_id=""; check_sha=""
origin_control=""; origin_status=""; origin_matched=null
edge_control=""; edge_status=""; edge_matched=null; marker_ok=null
blocks=(); finished=false; failed_line=""

num() { if [[ "$1" =~ ^[0-9]+$ ]]; then echo "$1"; else echo null; fi; }

finish() { # verdict message: write the evidence, the output and the summary, then exit
  finished=true
  local verdict="$1" message="$2"
  jq -n --arg cve "${CVE:-}" --arg kind "${kind}" --arg id "${check_id}" --arg sha "${check_sha}" \
    --arg tv "${TEMPLATES_VERSION:-}" --arg origin "${ORIGIN_URL:-}" --arg edge "${EDGE_URL:-}" \
    --arg blocks "$(IFS=,; echo "${blocks[*]}")" --argjson insecure "$([ "${INSECURE_TLS:-false}" = true ] && echo true || echo false)" \
    --argjson oc "$(num "${origin_control}")" --argjson os "$(num "${origin_status}")" --argjson om "${origin_matched}" \
    --argjson ec "$(num "${edge_control}")" --argjson es "$(num "${edge_status}")" --argjson em "${edge_matched}" \
    --argjson mk "${marker_ok}" --arg verdict "${verdict}" --arg message "${message}" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{cve: $cve, check: {kind: $kind, id: $id, sha256: $sha, "templates-version": $tv},
      "origin-url": $origin, "edge-url": $edge,
      "block-status": ($blocks | split(",") | map(select(. != "") | tonumber)), "insecure-tls": $insecure,
      origin: {"control-status": $oc, status: $os, matched: $om},
      edge: {"control-status": $ec, status: $es, matched: $em, "marker-matched": $mk},
      verdict: $verdict, message: $message, timestamp: $ts}' > "${OUT_DIR}/virtual-patch-${cve_name}.json" \
    || err "could not write the evidence file"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "verdict=${verdict}" >> "${GITHUB_OUTPUT}"; fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### Virtual patch: ${CVE:-}"
      echo
      echo "| Verdict | Check | Origin status | Origin matched | Edge control | Edge status | Edge matched |"
      echo "|---|---|---|---|---|---|---|"
      echo "| **${verdict}** | ${kind:-none} \`${check_id}\` | ${origin_status} | ${origin_matched} | ${edge_control} | ${edge_status} | ${edge_matched} |"
      echo
      echo "${message}"
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
  if [ "${verdict}" = blocked ]; then echo "${message}"; exit 0; fi
  err "${message}"; exit 1
}
trap 'failed_line="${LINENO}"' ERR
# Any exit that did not go through finish() (a bug, a missing tool) still leaves a verdict.
trap 'rc=$?; [ "${finished}" = true ] || finish tool-error "virtual-patch.sh stopped (exit ${rc}, line ${failed_line:-unknown}) before a verdict"' EXIT

# --- Inputs -----------------------------------------------------------------
[[ "${CVE:-}" =~ ^CVE-[0-9]{4}-[0-9]{4,}$ ]] || finish invalid-input "cve must look like CVE-2026-12345, got '${CVE:-}'"
cve_name="${CVE}"
for name in ORIGIN_URL EDGE_URL; do
  [[ "${!name:-}" =~ ^https?://[^[:space:]/?#]+([/?#][^[:space:]]*)?$ ]] \
    || finish invalid-input "$(tr '_A-Z' '-a-z' <<< "${name}") must be an http:// or https:// URL"
done
IFS=',' read -r -a parts <<< "${BLOCK_STATUS:-403}"
for c in "${parts[@]}"; do
  c="${c//[[:space:]]/}"; [ -n "${c}" ] || continue
  [[ "${c}" =~ ^[1-5][0-9]{2}$ ]] || finish invalid-input "block-status '${c}' is not an HTTP status code"
  blocks+=("${c}")
done
[ "${#blocks[@]}" -gt 0 ] || finish invalid-input "block-status names no status code"
for name in BLOCK_MARKER PAYLOAD_MATCH; do
  rc=0; grep -qE -e "${!name:-}" <<< "" 2>/dev/null || rc=$?
  [ -z "${!name:-}" ] || [ "${rc}" -le 1 ] || finish invalid-input "$(tr '_A-Z' '-a-z' <<< "${name}") is not a valid extended regex"
done

host_of() { # URL -> lower-case host without userinfo or port
  local h="${1#*://}"; h="${h%%[/?#]*}"; h="${h##*@}"
  if [[ "${h}" == \[* ]]; then h="${h%%]*}]"; else h="${h%%:*}"; fi
  h="${h%.}"; echo "${h,,}"
}
[ "$(host_of "${ORIGIN_URL}")" != "$(host_of "${EDGE_URL}")" ] \
  || finish refused "origin-url and edge-url have the same host ($(host_of "${EDGE_URL}")): origin-url must be a staging or other non-production deployment, never production behind a detect-only WAF"

tls=(); [ "${INSECURE_TLS:-false}" != true ] || tls=(-k)
is_block() { local s; for s in "${blocks[@]}"; do [ "$1" = "${s}" ] && return 0; done; return 1; }
method_ok() { case "$1" in GET|HEAD) return 0 ;; esac; [ "${APPROVED_NON_GET:-false}" = true ]; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

# shortcut: line-based reading of the template YAML (no YAML parser on every
# runner). It is the second layer behind TEMPLATE_SHA256 and reads only the
# nuclei-templates layout; anything it cannot read is refused, never run.
template_refusal() { # file -> prints a reason, or "method:<M>" when the template may run
  local f="$1" tag
  grep -qE '^(http|requests):' "${f}" || { echo "it has no HTTP requests"; return; }
  if grep -qE '^(network|tcp|dns|file|headless|ssl|websocket|whois|code|javascript|flow|workflows):' "${f}"; then
    echo "it uses a protocol or flow other than plain HTTP"; return
  fi
  grep -qE '^[[:space:]]+unsafe:[[:space:]]*true' "${f}" && { echo "it sets unsafe: true (raw socket requests, such as request smuggling)"; return; }
  grep -qE '^[[:space:]]+fuzzing:' "${f}" && { echo "it is a fuzzing template"; return; }
  for tag in intrusive dos smuggling desync; do
    grep -qiE -e "^[[:space:]]+tags:.*(^|[ ,:\"'])${tag}([ ,\"']|$)" "${f}" && { echo "it is tagged ${tag}"; return; }
  done
  grep -qi -e interactsh "${f}" && { echo "it needs interactsh (out-of-band interaction), which is off here; use payload-file"; return; }
  grep -qE -e 'compare_versions' "${f}" && { echo "it compares versions instead of sending the exploit; use payload-file"; return; }
  if grep -qE '^[[:space:]]+(- )?(payloads|attack|race|race_count|threads|pipeline|redirects|host-redirects|max-redirects|self-contained|req-condition):' "${f}"; then
    echo "it uses $(grep -oE '^[[:space:]]+(- )?(payloads|attack|race|race_count|threads|pipeline|redirects|host-redirects|max-redirects|self-contained|req-condition):' "${f}" | head -n 1 | sed -E 's/^[[:space:]]+(- )?//; s/:$//'), which can send more than one request or leave edge-url"
    return
  fi
  grep -qE '^[[:space:]]+@[A-Za-z-]+:' "${f}" && { echo "it has a raw request annotation (@...), which can change the target"; return; }
  grep -qE '^[[:space:]]+max-request:[[:space:]]*1[[:space:]]*$' "${f}" || { echo "it does not declare max-request: 1; only single-request templates run (use payload-file)"; return; }
  awk '
    function ind(s) { match(s, /^ */); return RLENGTH }
    function refuse(r) { if (!out) out = r }
    function endbody() { if (body >= 0 && !seen) refuse("it has a raw request whose request line could not be read"); body = -1 }
    { sub(/\r$/, "") }
    /^[^[:space:]#]/ {
      endbody(); inhttp = ($0 ~ /^(http|requests):[[:space:]]*$/)
      if ($0 ~ /^(http|requests):/) { blocks++; if (!inhttp) refuse("its http: block could not be read") }
      key = ""; next
    }
    !inhttp { next }
    /^[[:space:]]*(#.*)?$/ { next }
    {
      i = ind($0); t = substr($0, i + 1)
      if (body >= 0) {
        if (i > body) {
          if (!seen) { seen = 1; if (t ~ /^[A-Z]+ [^ ]+ HTTP\/1\.[01]$/) { split(t, a, " "); methods = methods " " a[1] } else refuse("it has a raw request whose request line could not be read") }
          next
        }
        endbody()
      }
      if (entry < 0 && t ~ /^- /) entry = i
      if (i == entry && t ~ /^- /) { entries++; t = substr(t, 3); i += 2; key = "" }
      else if (i <= entry) refuse("its http: block could not be read")
      if (key != "" && i > keyind) {
        if (t !~ /^- /) next
        reqs++
        if (key == "raw") { if (t ~ /^- \|[-+]?[[:space:]]*$/) { body = i; seen = 0 } else refuse("it has a raw request that is not a | block") }
        else if (t !~ ("^- [\"" q "]?[{][{](BaseURL|RootURL)[}][}]")) refuse("it has a path that does not start with {{BaseURL}} or {{RootURL}}")
        next
      }
      key = ""
      if (t ~ /^(path|raw):[[:space:]]*$/) { key = substr(t, 1, index(t, ":") - 1); keyind = i; next }
      if (t ~ /^(path|raw):/) { refuse("its " substr(t, 1, index(t, ":") - 1) ": list could not be read"); next }
      if (t ~ /^method:/) {
        m = t; sub(/^method:[[:space:]]*/, "", m); sub(/[[:space:]]+#.*$/, "", m); gsub("[\"" q "]", "", m)
        if (m ~ /^[A-Z]+$/) { methods = methods " " m; hasmethod = 1 } else refuse("its method (" m ") is not a literal method")
      }
    }
    END {
      endbody()
      if (blocks != 1) refuse("it has " blocks " http: blocks")
      else if (entries != 1) refuse("it has " entries + 0 " request blocks; only single-request templates run (use payload-file)")
      else if (reqs != 1) refuse("it sends " reqs + 0 " requests; only single-request templates run (use payload-file)")
      if (out) { print out; exit }
      if (methods == "") methods = " GET"
      n = split(methods, ms, " "); for (k = 1; k <= n; k++) print "method:" ms[k]
    }' q="'" entry=-1 body=-1 "${f}"
}

# --- Select the check ---------------------------------------------------------
[ -d "${TEMPLATES_DIR:-}" ] || finish tool-error "the nuclei-templates release is not installed (TEMPLATES_DIR '${TEMPLATES_DIR:-}')"
hits=()
mapfile -t hits < <(grep -rliE --include='*.yaml' -e "^id:[[:space:]]*${CVE}[[:space:]]*$" -- "${TEMPLATES_DIR}" | sort || true)
if [ "${#hits[@]}" -gt 1 ]; then
  finish tool-error "more than one template has id ${CVE}: ${hits[*]#"${TEMPLATES_DIR%/}/"}"
elif [ "${#hits[@]}" -eq 1 ]; then
  kind=template; tpl="${hits[0]}"; check_id="${tpl#"${TEMPLATES_DIR%/}/"}"; check_sha="$(sha256 "${tpl}")"
  [ -n "${TEMPLATE_SHA256:-}" ] || finish template-not-reviewed "template ${check_id} was not run: read it (nuclei-templates ${TEMPLATES_VERSION:-unknown}), then set template-sha256 to its SHA-256 (in the evidence file)"
  [ "${TEMPLATE_SHA256,,}" = "${check_sha}" ] || finish template-not-reviewed "template ${check_id} was not run: its SHA-256 is ${check_sha}, not the reviewed ${TEMPLATE_SHA256}"
  classified="$(template_refusal "${tpl}")"
  [ -n "${classified}" ] || finish tool-error "template ${check_id} could not be classified"
  [[ "${classified}" == method:* ]] || finish refused "template ${check_id} was not run: ${classified}"
  while IFS= read -r m; do
    method_ok "${m#method:}" || finish refused "template ${check_id} was not run: it sends a ${m#method:} request (set approved-non-get after reviewing it)"
  done <<< "${classified}"
  [ -x "${NUCLEI:-}" ] || finish tool-error "nuclei is not installed (NUCLEI '${NUCLEI:-}')"
elif [ -n "${PAYLOAD_FILE:-}" ]; then
  kind="payload-file"; check_id="${PAYLOAD_FILE}"
  case "${PAYLOAD_FILE}" in /*|*..*|*$'\n'*) finish invalid-input "payload-file must be a path inside the calling repo" ;; esac
  payload="${CALLER_DIR:-${PWD}}/${PAYLOAD_FILE}"
  [ -f "${payload}" ] || finish invalid-input "payload-file ${PAYLOAD_FILE} not found"
  check_sha="$(sha256 "${payload}")"
  [ -n "${PAYLOAD_MATCH:-}" ] || finish invalid-input "payload-file needs payload-match: the regex a vulnerable response matches"
  # Raw request: "METHOD /path HTTP/1.1", headers, blank line, body.
  first="$(head -n 1 "${payload}" | tr -d '\r')"
  read -r METHOD TARGET _ <<< "${first}"
  [[ "${METHOD}" =~ ^[A-Z]+$ && "${TARGET}" == /* ]] || finish invalid-input "payload-file must start with a request line such as 'GET /path HTTP/1.1'"
  method_ok "${METHOD}" || finish refused "payload-file was not run: it sends a ${METHOD} request (set approved-non-get after reviewing it)"
  headers=(); : > "${OUT_DIR}/payload-body"
  { read -r _
    while IFS= read -r h; do
      h="${h%$'\r'}"; [ -n "${h}" ] || break
      # curl sets these; a copied Accept-Encoding would give a compressed body grep cannot read.
      case "${h,,}" in host:*|content-length:*|accept-encoding:*) ;; *) headers+=(-H "${h}") ;; esac
    done
    cat > "${OUT_DIR}/payload-body"; } < "${payload}"
else
  finish no-check "no nuclei-templates check for ${CVE} yet; supply payload-file (nuclei-templates ${TEMPLATES_VERSION:-unknown})"
fi

# --- Requests -----------------------------------------------------------------
# control URL -> prints the status of a plain GET (curl verifies TLS unless
# INSECURE_TLS); fails when there is no HTTP answer.
control() { curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -H 'Accept-Encoding: identity' "${tls[@]}" -- "$1"; }

# run URL label -> sets status (empty: no answer), matched, and <label>/response.
run() {
  local dir="${OUT_DIR}/$2"; mkdir -p "${dir}"; status=""; matched=false; : > "${dir}/response"
  if [ "${kind}" = template ]; then
    # One request, at most one per second; no interactsh, no redirects.
    if ! "${NUCLEI}" -t "${tpl}" -u "$1" -duc -nc -ni -dr -rl 1 -c 1 -bs 1 \
        -je "${dir}/results.json" -or -sresp -srd "${dir}/responses" > "${dir}/nuclei.txt" 2>&1; then
      cat "${dir}/nuclei.txt"; finish tool-error "nuclei failed against $2 ($1)"
    fi
    [ -f "${dir}/results.json" ] || { cat "${dir}/nuclei.txt"; finish tool-error "nuclei wrote no export for $2"; }
    local files=()
    mapfile -t files < <(find "${dir}/responses" -type f 2>/dev/null)
    [ "${#files[@]}" -le 1 ] || finish tool-error "nuclei stored ${#files[@]} response files for $2; a single-request check stores one"
    if [ "${#files[@]}" -eq 1 ]; then
      # The stored file holds the request dump, then the response: keep the response.
      awk 'f || /^HTTP\/[0-9.]+ [0-9][0-9][0-9]/ {f = 1} f' "${files[0]}" > "${dir}/response"
      status="$(head -n 1 "${dir}/response" | awk '{print $2}')"
    fi
    if [ "$(jq 'length' "${dir}/results.json")" -gt 0 ]; then matched=true; fi
  else
    local body=() how=(-X "${METHOD}")
    [ ! -s "${OUT_DIR}/payload-body" ] || body=(--data-binary "@${OUT_DIR}/payload-body")
    [ "${METHOD}" != HEAD ] || how=(--head)
    status="$(curl -sS --path-as-is -i -o "${dir}/response" -w '%{http_code}' --max-time 30 \
      -H 'Accept-Encoding: identity' "${tls[@]}" "${how[@]}" "${headers[@]}" "${body[@]}" -- "${1%/}${TARGET}" 2> "${dir}/curl.err")" \
      || { cat "${dir}/curl.err"; status=""; }
    if grep -qE -e "${PAYLOAD_MATCH}" "${dir}/response"; then matched=true; fi
  fi
  [[ "${status}" =~ ^[1-5][0-9]{2}$ ]] || status=""
}

origin_control="$(control "${ORIGIN_URL}" 2> "${OUT_DIR}/origin-control.err")" || {
  origin_control=""; finish origin-error "origin-url does not answer from the runner: $(head -c 300 "${OUT_DIR}/origin-control.err"); the origin run is inconclusive"
}
edge_control="$(control "${EDGE_URL}" 2> "${OUT_DIR}/edge-control.err")" || {
  edge_control=""; finish edge-error "edge-url does not answer from the runner: $(head -c 300 "${OUT_DIR}/edge-control.err")"
}
! is_block "${edge_control}" || finish edge-blocks-everything "the edge answered the control request (GET edge-url, no payload) with ${edge_control}, a block status: it blocks the runner, not the CVE, so a block of the check would prove nothing"

run "${ORIGIN_URL}" origin
origin_matched="${matched}"; origin_status="${status}"
if [ "${origin_matched}" != true ]; then
  case "${origin_status}" in
    2??|3??|404)
      finish origin-not-vulnerable "the ${kind} check does not match the origin (it answered ${origin_status}): if this virtual patch was verified before, the patch landed: remove the virtual patch rule; otherwise the check does not reproduce ${CVE} on the origin, so the edge result would prove nothing" ;;
    "")
      finish origin-error "the origin did not answer the ${kind} check: the origin run is inconclusive; check the origin, the virtual patch rule stays" ;;
    *)
      finish origin-error "the origin answered the ${kind} check with ${origin_status}: the origin run is inconclusive; check the origin, the virtual patch rule stays" ;;
  esac
fi
sleep 1
run "${EDGE_URL}" edge
edge_matched="${matched}"; edge_status="${status}"
[ -n "${edge_status}" ] || finish edge-error "the edge did not answer the ${kind} check (no HTTP response): inconclusive; a WAF that drops the connection instead of answering with a block status is not supported"
[ "${edge_matched}" = false ] || finish not-blocked "virtual patch does not block ${CVE}: the check matches through the edge (status ${edge_status})"
is_block "${edge_status}" || finish not-blocked "virtual patch does not block ${CVE}: the edge answered ${edge_status}, not a block status (${blocks[*]})"
if [ -n "${BLOCK_MARKER:-}" ]; then
  if grep -qE -e "${BLOCK_MARKER}" "${OUT_DIR}/edge/response"; then marker_ok=true; else marker_ok=false
    finish not-blocked "virtual patch does not block ${CVE}: the edge response (${edge_status}) does not carry the block marker"
  fi
fi
finish blocked "virtual patch blocks ${CVE}: the check matches the origin (${origin_status}) and the edge answered ${edge_status}"
