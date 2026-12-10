#!/usr/bin/env bash
# Dumps what the runtime-relevance exporter reads from the current kubectl
# context into OUT_DIR (issue #179): Kubescape VulnerabilityManifestSummaries
# and VulnerabilityManifests (all CVEs in an image; CVEs in the packages a
# workload loaded), and Trivy Operator VulnerabilityReports. A CRD the
# cluster does not have gives an empty list; any other kubectl error (timeout,
# expired token, RBAC) fails, so a broken read never publishes an empty export.
set -euo pipefail
OUT="${OUT_DIR:?}"
mkdir -p "${OUT}/manifests"
ERR="$(mktemp)"
trap 'rm -f "${ERR}"' EXIT

k() {  # kubectl with a timeout; stderr kept in ERR
  kubectl --request-timeout=60s "$@" 2> "${ERR}"
}
missing_crd() {  # <resource>: the last k call failed because the CRD is absent
  if grep -qiE "doesn't have a resource type|could not find the requested resource" "${ERR}"; then
    echo "::warning title=runtime-relevance::no $1 in this cluster"
    return 0
  fi
  echo "::error title=runtime-relevance::kubectl get $1 failed: $(head -c 500 "${ERR}")"
  return 1
}

list() {  # <resource> <file>
  if ! k get "$1" -A -o json > "${OUT}/$2"; then
    missing_crd "$1"
    echo '{"items":[]}' > "${OUT}/$2"
  fi
}
list vulnerabilitymanifestsummaries.spdx.softwarecomposition.kubescape.io summaries.json
list vulnerabilityreports.aquasecurity.github.io trivy.json

# Every VulnerabilityManifest: image-wide ones (label kubescape.io/context
# non-filtered) and per-workload ones holding only CVEs in loaded packages
# (filtered). The list call may omit payloads, so fetch each one.
VM=vulnerabilitymanifests.spdx.softwarecomposition.kubescape.io
if ! names="$(k get "${VM}" -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  missing_crd "${VM}"
  names=""
fi
while read -r ns name; do
      [ -n "${name}" ] || continue
      # Write then rename: a manifest deleted after the list (rollout) leaves no empty file.
      if k get "${VM}" -n "${ns}" "${name}" -o json > "${OUT}/manifests/.${ns}__${name}.part"; then
        mv "${OUT}/manifests/.${ns}__${name}.part" "${OUT}/manifests/${ns}__${name}.json"
      else
        rm -f "${OUT}/manifests/.${ns}__${name}.part"
        echo "::warning title=runtime-relevance::manifest ${ns}/${name} not readable"
      fi
    done <<< "${names}"
echo "collected $(jq '.items | length' "${OUT}/summaries.json") summaries, $(find "${OUT}/manifests" -name '*.json' | wc -l) manifests, $(jq '.items | length' "${OUT}/trivy.json") trivy reports"
