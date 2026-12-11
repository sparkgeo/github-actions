#!/usr/bin/env bash
# Checks for the runtime-sensor deploy script without a cluster: kubectl is a
# stub that keeps namespace labels in files, helm renders for real (template)
# and records installs. Needs helm, curl and network for the pinned charts.
# shellcheck disable=SC2015  # A && B || fail: fail when either check is false.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D="${HERE}/../../.github/actions/runtime-sensor/deploy.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "${TMP}/bin" "${TMP}/cache" "${TMP}/rules"

REAL_HELM="$(command -v helm)" REAL_CURL="$(command -v curl)"
export REAL_HELM REAL_CURL CACHE="${TMP}/cache" STATE="${TMP}/state" LOG="${TMP}/calls.log"
cat > "${TMP}/bin/curl" <<'SH'
#!/usr/bin/env bash
# Downloads each chart once per test run.
out="" url=""
while [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
c="${CACHE}/$(basename "${url}")"
[ -f "${c}" ] || "${REAL_CURL}" -sSfL -o "${c}" "${url}"
cp "${c}" "${out}"
SH
cat > "${TMP}/bin/helm" <<'SH'
#!/usr/bin/env bash
case "$1" in
  template) exec "${REAL_HELM}" "$@" ;;
  status) exit "${HELM_STATUS_RC:-1}" ;;
  upgrade) echo "helm $*" >> "${LOG}"; exit "${HELM_UPGRADE_RC:-0}" ;;
esac
SH
cat > "${TMP}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
# Namespace labels live in ${STATE}/<key> files; ${STATE} exists once the namespace does.
echo "kubectl $*" >> "${LOG}"
case "$1 $2" in
  "get namespace")
    [ -d "${STATE}" ] || exit 1
    case "$*" in
      *managed-by*) cat "${STATE}/sparkgeo.io_managed-by" 2>/dev/null || true ;;
      *enforce*) cat "${STATE}/pod-security.kubernetes.io_enforce" 2>/dev/null || true ;;
    esac ;;
  "create namespace") mkdir "${STATE}" ;;
  "label --overwrite"|"label namespace")
    for a in "$@"; do
      case "${a}" in
        *=*) printf '%s' "${a#*=}" > "${STATE}/$(tr / _ <<< "${a%%=*}")" ;;
        *-) rm -f "${STATE}/$(tr / _ <<< "${a%-}")" ;;
      esac
    done ;;
esac
exit 0
SH
chmod +x "${TMP}/bin/"*

deploy() {  # <sensor> [VAR=value ...]: rc in rc, output in out
  local sensor="$1"; shift
  : > "${LOG}"
  set +e
  out="$(env PATH="${TMP}/bin:${PATH}" SENSOR="${sensor}" RULES_DIR="${TMP}/rules" NAMESPACE='' \
    FALCO_VERSION=9.2.0 FALCO_SHA256=5e0699e68e5e4abd5eab1d501b3e0300a15888f3a5c2b0977bf3ca3229a8d04a \
    TETRAGON_VERSION=1.7.1 TETRAGON_SHA256=79ec0f7d35b6fcad99ca317348deac136c00b674430c28be17aa818d2015c632 \
    "$@" bash "${D}" 2>&1)"
  rc=$?
  set -e
}
label() { cat "${STATE}/$(tr / _ <<< "$1")" 2>/dev/null || echo unset; }
installed() { grep -q '^helm upgrade' "${LOG}"; }

echo "== webhook: no credentials, query or fragment"
for url in 'https://user:pw@siem.example/hook' 'https://siem.example/hook?token=abc' 'https://siem.example/hook#k' \
  'https://siem.example/a;t=1' 'ftp://siem.example/hook' 'https://siem.example/%3Ftoken'; do
  deploy falco SIDEKICK_WEBHOOK="${url}"
  [ "${rc}" -ne 0 ] && grep -q 'sidekick-webhook must be' <<< "${out}" || fail "webhook ${url} accepted: ${out}"
  installed && fail "installed with webhook ${url}"
done

echo "== namespace name is validated"
deploy falco NAMESPACE='falco --all'
[ "${rc}" -ne 0 ] && grep -q 'namespace must be' <<< "${out}" || fail "bad namespace accepted: ${out}"

echo "== falco: new namespace is created, marked and made privileged; images pinned"
rm -rf "${STATE}"
deploy falco SIDEKICK_WEBHOOK='https://wazuh.example:8443/falco/events'
[ "${rc}" -eq 0 ] || fail "default falco deploy: ${out}"
[ "$(label sparkgeo.io/managed-by)" = runtime-sensor ] || fail "no ownership marker"
[ "$(label pod-security.kubernetes.io/enforce)" = privileged ] || fail "PSA not privileged"
grep -q 'pins.json' "${LOG}" || fail "falco installed without the digest pins"

echo "== falco: an existing namespace it does not own is left alone"
rm -rf "${STATE}"; mkdir "${STATE}"; printf baseline > "${STATE}/pod-security.kubernetes.io_enforce"
deploy falco NAMESPACE=prod-app
[ "${rc}" -ne 0 ] && grep -q 'is not owned by runtime-sensor' <<< "${out}" || fail "foreign namespace accepted: ${out}"
[ "$(label pod-security.kubernetes.io/enforce)" = baseline ] || fail "foreign namespace PSA changed"
installed && fail "installed into a foreign namespace"

echo "== falco: an existing namespace holding the falco release is adopted"
deploy falco HELM_STATUS_RC=0
[ "${rc}" -eq 0 ] && [ "$(label sparkgeo.io/managed-by)" = runtime-sensor ] || fail "falco release namespace not adopted: ${out}"

echo "== falco: a failed install restores the previous PSA level"
printf baseline > "${STATE}/pod-security.kubernetes.io_enforce"
deploy falco HELM_UPGRADE_RC=1
[ "${rc}" -ne 0 ] && [ "$(label pod-security.kubernetes.io/enforce)" = baseline ] || fail "PSA not restored: $(label pod-security.kubernetes.io/enforce)"
rm -f "${STATE}/pod-security.kubernetes.io_enforce"
deploy falco HELM_UPGRADE_RC=1
[ "${rc}" -ne 0 ] && [ "$(label pod-security.kubernetes.io/enforce)" = unset ] || fail "PSA label not removed: $(label pod-security.kubernetes.io/enforce)"

echo "== an image not pinned by digest fails before anything is installed"
echo '{"falcosidekick": {"image": {"tag": "2.32.0"}}}' > "${TMP}/unpinned.json"
rm -rf "${STATE}"
deploy falco SIDEKICK_WEBHOOK='https://wazuh.example/falco' EXTRA_VALUES="${TMP}/unpinned.json"
[ "${rc}" -ne 0 ] && grep -q 'not pinned by digest' <<< "${out}" || fail "unpinned falcosidekick accepted: ${out}"
[ ! -d "${STATE}" ] && ! installed || fail "cluster touched before the pin check"
echo '{"tetragon": {"image": {"override": "quay.io/cilium/tetragon:v1.7.1"}}}' > "${TMP}/unpinned.json"
deploy tetragon EXTRA_VALUES="${TMP}/unpinned.json"
[ "${rc}" -ne 0 ] && grep -q 'not pinned by digest' <<< "${out}" || fail "unpinned tetragon accepted: ${out}"

echo "== tetragon: default chart deploys with every image pinned"
deploy tetragon
[ "${rc}" -eq 0 ] && grep -q 'pins.json' "${LOG}" || fail "default tetragon deploy: ${out}"

echo "all runtime-sensor deploy checks passed"
