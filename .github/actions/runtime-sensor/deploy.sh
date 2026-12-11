#!/usr/bin/env bash
# Installs or upgrades the runtime sensor into the current kubectl context
# (issue #16). Inputs via env: SENSOR (falco|tetragon), RULES_DIR, NAMESPACE,
# FALCO_VERSION, FALCO_SHA256, TETRAGON_VERSION, TETRAGON_SHA256,
# SIDEKICK_WEBHOOK (falco: forward alerts, e.g. to Wazuh), EXTRA_VALUES,
# TIMEOUT. Charts are fetched by pinned version and checked against SHA-256;
# every container image the release renders must be pinned by digest.
set -euo pipefail

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fetch() {  # <url> <sha256> <out>
  curl -sSfL -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { echo "::error title=runtime-sensor::checksum mismatch for $1"; exit 1; }
}

# Each chart's usual home unless the caller names one.
if [ -z "${NAMESPACE:-}" ]; then
  if [ "${SENSOR}" = tetragon ]; then NAMESPACE=kube-system; else NAMESPACE=falco; fi
fi

if ! [[ "${NAMESPACE}" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]]; then
  echo "::error title=runtime-sensor::namespace must be a Kubernetes namespace name (lower-case DNS label)"
  exit 1
fi

# Security events leave the cluster here: no credentials in the URL (it lands
# in the Helm release and the logs), http(s) only: host[:port] and a plain
# path, no user:password@, query or fragment. Authenticated webhooks belong in
# a Kubernetes Secret (falcosidekick.config.existingSecret via extra-values).
if [ -n "${SIDEKICK_WEBHOOK:-}" ] && ! [[ "${SIDEKICK_WEBHOOK}" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]; then
  echo "::error title=runtime-sensor::sidekick-webhook must be an http(s) URL of host[:port] and a plain path, with no user:password@, query (?) or fragment (#)"
  exit 1
fi

mapfile -t files < <(find "${RULES_DIR}" -type f \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null | sort)
extra=()
case "${EXTRA_VALUES:-}" in *[[:cntrl:]]*) echo "::error title=runtime-sensor::extra-values has a control character"; exit 1 ;; esac
[ -z "${EXTRA_VALUES:-}" ] || extra=("--values=${EXTRA_VALUES}")

# Digest pins for the images the default chart versions deploy (multi-arch
# index digests from docker buildx imagetools inspect). Change them with the
# chart version; another chart version needs its pins in extra-values.
pins() {  # <out>: values file with the pins for SENSOR at its chart version, or {}
  case "${SENSOR}/${FALCO_VERSION:-}/${TETRAGON_VERSION:-}" in
    falco/9.2.0/*) cat > "$1" <<'JSON' ;;
{"image": {"tag": "0.45.0@sha256:788f1129c542171813083d4afc61b16730a47dde8c23d9c39370acef996349b6"},
 "falcoctl": {"image": {"tag": "0.14.2@sha256:90ba9627886e8f26b746fa52465d755b28ee49b76eb1d047a0fefd8cadb21907"}},
 "falcosidekick": {"image": {"tag": "2.32.0@sha256:1976da72151850aae4436f33a5ed94bdef469f42a9b61c182b4feeb5441fb081"}},
 "k8s-metacollector": {"image": {"tag": "0.1.4@sha256:2c9b17ec36e8841d8583c8e6c7b20df847bb69217a18c0da93bb288ea51d47bc"}}}
JSON
    tetragon/*/1.7.1) cat > "$1" <<'JSON' ;;
{"tetragon": {"image": {"override": "quay.io/cilium/tetragon:v1.7.1@sha256:afc9458ba4bc3f2795da3df6b03d88ce50e175ac3903027de8036e2046b84a02"}},
 "tetragonOperator": {"image": {"override": "quay.io/cilium/tetragon-operator:v1.7.1@sha256:cd8b71f6860e4b969c195baa52ddf337505098157e0123577f2db3328b591379"}},
 "export": {"stdout": {"image": {"override": "quay.io/cilium/hubble-export-stdout:v1.1.1@sha256:cf701f96d1c8de30231792e35733e1ab07451e11751ef4f676f482836759da06"}}},
 "rthooks": {"image": {"override": "quay.io/cilium/tetragon-rthooks:v0.8@sha256:e4ef2d3758a1d3f3dff145fe34213072695c45f4b8f316fe3f97fb4e6a1b1b57"}}}
JSON
    *) echo '{}' > "$1" ;;
  esac
}

# Privileged DaemonSets: refuse to install any container image a tag can move.
pinned_only() {  # <release> <chart> <helm template args...>
  local unpinned
  helm template "$1" "$2" -n "${NAMESPACE}" --skip-tests "${@:3}" > "${TMP}/rendered.yaml"
  unpinned="$(grep -E '^[[:space:]-]*image:' "${TMP}/rendered.yaml" | grep -Ev '@sha256:[0-9a-f]{64}"?[[:space:]]*$' || true)"
  if [ -n "${unpinned}" ]; then
    echo "::error title=runtime-sensor::$1 would run images not pinned by digest; pin them in extra-values (image tag 'x.y.z@sha256:...'): $(tr -s ' \n' ' ' <<< "${unpinned}")"
    exit 1
  fi
}

case "${SENSOR}" in
  falco)
    fetch "https://github.com/falcosecurity/charts/releases/download/falco-${FALCO_VERSION}/falco-${FALCO_VERSION}.tgz" \
      "${FALCO_SHA256}" "${TMP}/falco.tgz"
    pins "${TMP}/pins.json"
    # Values as JSON (valid YAML): each custom rules file becomes one entry of
    # customRules, mounted next to the default rules.
    python3 -I - "${TMP}/values.json" "${SIDEKICK_WEBHOOK:-}" "${files[@]}" <<'PY'
import json, os, sys
out, webhook, files = sys.argv[1], sys.argv[2], sys.argv[3:]
v = {
    "driver": {"kind": "modern_ebpf"},
    "tty": True,
    "collectors": {"kubernetes": {"enabled": True}},
    "customRules": {f"{i:04d}-{os.path.basename(p)}": open(p, encoding="utf-8").read() for i, p in enumerate(files)},
}
if webhook:
    v["falcosidekick"] = {"enabled": True, "config": {"webhook": {"address": webhook}}}
json.dump(v, open(out, "w"), indent=1)
PY
    vals=(-f "${TMP}/pins.json" -f "${TMP}/values.json" "${extra[@]}")
    pinned_only falco "${TMP}/falco.tgz" "${vals[@]}"
    # modern_ebpf needs privileged pods: say so to Pod Security Admission, but
    # only on a namespace this action owns (it created or marked it, or it
    # already holds the falco release): never weaken some other namespace.
    if kubectl get namespace "${NAMESPACE}" > /dev/null 2>&1; then
      owner="$(kubectl get namespace "${NAMESPACE}" -o jsonpath='{.metadata.labels.sparkgeo\.io/managed-by}')"
      if [ "${owner}" != runtime-sensor ] && ! helm status falco -n "${NAMESPACE}" > /dev/null 2>&1; then
        echo "::error title=runtime-sensor::namespace ${NAMESPACE} exists and is not owned by runtime-sensor (no sparkgeo.io/managed-by=runtime-sensor label, no falco release); refusing to set its Pod Security enforce level to privileged"
        exit 1
      fi
    else
      kubectl create namespace "${NAMESPACE}" > /dev/null
    fi
    prev="$(kubectl get namespace "${NAMESPACE}" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')"
    kubectl label --overwrite namespace "${NAMESPACE}" sparkgeo.io/managed-by=runtime-sensor \
      pod-security.kubernetes.io/enforce=privileged > /dev/null
    if ! helm upgrade --install falco "${TMP}/falco.tgz" -n "${NAMESPACE}" "${vals[@]}" \
      --atomic --wait --timeout "${TIMEOUT:-10m}"; then
      # --atomic rolls the release back, not the label set outside it.
      if [ -n "${prev}" ]; then
        kubectl label --overwrite namespace "${NAMESPACE}" "pod-security.kubernetes.io/enforce=${prev}" > /dev/null
      else
        kubectl label namespace "${NAMESPACE}" pod-security.kubernetes.io/enforce- > /dev/null
      fi
      echo "::error title=runtime-sensor::helm upgrade of falco failed and was rolled back; Pod Security enforce on ${NAMESPACE} restored to '${prev:-unset}'"
      exit 1
    fi
    chart="falco ${FALCO_VERSION} (modern_ebpf)"
    ;;
  tetragon)
    fetch "https://helm.cilium.io/tetragon-${TETRAGON_VERSION}.tgz" "${TETRAGON_SHA256}" "${TMP}/tetragon.tgz"
    pins "${TMP}/pins.json"
    pinned_only tetragon "${TMP}/tetragon.tgz" -f "${TMP}/pins.json" "${extra[@]}"
    helm upgrade --install tetragon "${TMP}/tetragon.tgz" -n "${NAMESPACE}" --create-namespace -f "${TMP}/pins.json" "${extra[@]}" \
      --atomic --wait --timeout "${TIMEOUT:-10m}"
    # The operator registers the TracingPolicy CRDs once it is up.
    kubectl wait --for condition=established --timeout 120s crd/tracingpolicies.cilium.io crd/tracingpoliciesnamespaced.cilium.io
    # Apply exactly the files the lint checked, labelled with this rules set,
    # then delete policies an earlier deploy applied that are gone from
    # rules-dir (removing a file removes its policy).
    rev=none
    if [ "${#files[@]}" -gt 0 ]; then
      rev="$(cat "${files[@]}" | sha256sum | cut -c1-16)"
      since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      fargs=()
      for f in "${files[@]}"; do fargs+=(-f "${f}"); done
      kubectl label --local "${fargs[@]}" -o yaml sparkgeo.io/managed-by=runtime-sensor "sparkgeo.io/rules-rev=${rev}" \
        | kubectl apply -f -
    fi
    kubectl delete tracingpolicies.cilium.io,tracingpoliciesnamespaced.cilium.io -A --ignore-not-found \
      -l "sparkgeo.io/managed-by=runtime-sensor,sparkgeo.io/rules-rev!=${rev}"
    if [ "${#files[@]}" -gt 0 ]; then
      # The API server accepts a policy the agent cannot load; the agent logs
      # it. Only lines since this apply count, from every agent pod.
      # shortcut: a fixed wait; a rejection logged later is missed. Poll per-policy state once Tetragon exposes it in the CRD status.
      sleep 20
      [ -n "$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=tetragon -o name)" ] \
        || { echo "::error title=runtime-sensor::no Tetragon agent pods in ${NAMESPACE} to check the policies against"; exit 1; }
      logs="$(kubectl -n "${NAMESPACE}" logs -l app.kubernetes.io/name=tetragon -c tetragon \
        --since-time "${since}" --tail=-1 --max-log-requests 200)"
      rejected="$(grep 'adding tracing policy failed' <<< "${logs}" || true)"
      if [ -n "${rejected}" ]; then
        echo "::error title=runtime-sensor::Tetragon rejected a TracingPolicy: $(head -1 <<< "${rejected}")"
        exit 1
      fi
    fi
    chart="tetragon ${TETRAGON_VERSION}"
    ;;
  *)
    echo "::error title=runtime-sensor::sensor must be falco or tetragon, got '${SENSOR}'"
    exit 1
    ;;
esac

{
  echo "### Runtime sensor"
  echo
  echo "| Sensor | Namespace | Custom rules files |"
  echo "|---|---|---|"
  echo "| ${chart} | ${NAMESPACE} | ${#files[@]} |"
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
kubectl get pods -n "${NAMESPACE}" -l "app.kubernetes.io/name=${SENSOR}"
