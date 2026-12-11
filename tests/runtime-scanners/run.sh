#!/usr/bin/env bash
# Checks for the runtime-relevance exporter and SARIF annotator (issue #179).
# The exporter runs on recorded Kubescape and Trivy Operator objects
# (fixtures/collected, captured from the kind CI job); the annotator on a
# fixture export and SARIF.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
A="${HERE}/../../.github/actions/runtime-relevance"
F="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
r() { jq -r --arg id "$1" ".runs[0].results[] | select(.ruleId == \$id) | $2" "${TMP}/$3.sarif"; }

echo "== export: recorded Kubescape 1.40 and Trivy Operator 0.36 objects"
python3 -I "${A}/export.py" --input "${F}/collected" --output "${TMP}/export.json" --cluster fixture --now 2026-10-15T22:00:00Z > /dev/null
e() { jq -r --arg w "$1" --arg p "$2" '.entries[] | select(.workload == $w and .package == $p) | .relevant' "${TMP}/export.json"; }
[ "$(e demo/Deployment/web libssl1.1)" = "true" ] || fail "loaded libssl1.1"
[ "$(e demo/Deployment/web libwebp6)" = "false" ] || fail "libwebp6 not loaded"
[ "$(e demo/Deployment/web perl-base)" = "false" ] || fail "perl-base not loaded"
[ "$(e demo/Deployment/worker libssl1.1)" = "unknown" ] || fail "workload without filtered manifest"
[ "$(jq '[.entries[] | select(.workload | test("/deployment/"))] | length' "${TMP}/export.json")" = "0" ] \
  || fail "workload kind not spelled as a Kubernetes kind"
[ "$(e demo/Deployment/web libssl1.1 | wc -l)" = "1" ] \
  || fail "summary duplicated a workload that has a filtered manifest"
[ "$(jq -r '.entries[] | select(.workload == "batch/ReplicaSet/batch-5d4f") | .source' "${TMP}/export.json" | sort -u)" = "trivy-operator" ] \
  || fail "trivy-only image"
[ "$(jq '[.entries[] | select(.source == "trivy-operator" and (.image | startswith("sha256:b997")))] | length' "${TMP}/export.json")" = "0" ] \
  || fail "trivy duplicated an image Kubescape covers"
[ "$(jq -r '.entries[] | select(.package == "libwebp6" and .workload == "demo/Deployment/web") | .image' "${TMP}/export.json")" = \
  "sha256:b997b0db9c2bc0a2fb803ced5fb9ff3a757e54903a28ada3e50412cc3ab7822f" ] || fail "image digest"
[ "$(jq -c .counts "${TMP}/export.json")" = '{"entries":15,"true":3,"false":3,"unknown":9}' ] || fail "counts $(jq -c .counts "${TMP}/export.json")"

FM="${F}/collected/manifests/security-scanners__replicaset-web-678fbbfc98-nginx-4165-35df.json"
copy() { rm -rf "${TMP:?}/${1:?}"; cp -R "${F}/collected" "${TMP}/$1"; }

echo "== export: a filtered manifest that is not complete gives unknown, not false"
copy partial
jq '.metadata.annotations["kubescape.io/completion"] = "partial"' "${FM}" > "${TMP}/partial/manifests/$(basename "${FM}")"
python3 -I "${A}/export.py" --input "${TMP}/partial" --output "${TMP}/partial.json" > /dev/null
[ "$(jq '[.entries[] | select(.workload == "demo/Deployment/web" and .relevant == false)] | length' "${TMP}/partial.json")" = "0" ] \
  || fail "partial manifest exported not-loaded packages"
[ "$(jq -r '.entries[] | select(.workload == "demo/Deployment/web" and .package == "libwebp6") | .relevant' "${TMP}/partial.json")" = "unknown" ] \
  || fail "partial manifest: libwebp6"

echo "== export: only the newest filtered manifest of a workload container counts"
copy rollout
# An older ReplicaSet's manifest that saw every package loaded must not win.
jq --slurpfile all "${F}/collected/manifests/security-scanners__docker.io-library-nginx-sha256-b997b0db9c2bc0a2fb803ced5fb9ff3a757e54903a28ada3e50412cc3ab7822f-b7822f.json" \
  '.metadata.name = "replicaset-web-old" | .metadata.creationTimestamp = "2026-10-01T00:00:00Z"
   | .spec.payload.matches = $all[0].spec.payload.matches' "${FM}" > "${TMP}/rollout/manifests/old.json"
python3 -I "${A}/export.py" --input "${TMP}/rollout" --output "${TMP}/rollout.json" > /dev/null
[ "$(jq -c .counts "${TMP}/rollout.json")" = "$(jq -c .counts "${TMP}/export.json")" ] || fail "old ReplicaSet counted: $(jq -c .counts "${TMP}/rollout.json")"
[ "$(jq -r '.entries[] | select(.workload == "demo/Deployment/web" and .package == "libwebp6") | .relevant' "${TMP}/rollout.json")" = "false" ] \
  || fail "old ReplicaSet's verdict won"

echo "== export: a different vulnerability database between the two manifests gives unknown"
copy dbskew
jq '.spec.metadata.tool.databaseVersion = "older"' "${FM}" > "${TMP}/dbskew/manifests/$(basename "${FM}")"
python3 -I "${A}/export.py" --input "${TMP}/dbskew" --output "${TMP}/dbskew.json" > /dev/null
[ "$(jq '[.entries[] | select(.workload == "demo/Deployment/web" and .relevant == false)] | length' "${TMP}/dbskew.json")" = "0" ] \
  || fail "database skew exported not-loaded packages"

echo "== export: Trivy rows for a workload Kubescape did not cover, even on a covered image"
copy cron
jq '.items += [.items[0] | .metadata.labels["trivy-operator.resource.kind"] = "CronJob"
  | .metadata.labels["trivy-operator.resource.name"] = "migrate"]' "${F}/collected/trivy.json" > "${TMP}/cron/trivy.json"
python3 -I "${A}/export.py" --input "${TMP}/cron" --output "${TMP}/cron.json" > /dev/null
[ "$(jq -r '[.entries[] | select(.workload == "demo/CronJob/migrate") | .relevant] | unique | join(",")' "${TMP}/cron.json")" = "unknown" ] \
  || fail "uncovered workload on a covered image"

echo "== collect: a manifest deleted between list and get leaves no empty file"
mkdir -p "${TMP}/bin"
cat > "${TMP}/bin/kubectl" <<'KUBECTL'
#!/usr/bin/env bash
case "$*" in
  *jsonpath*) printf 'ns1 gone\n' ;;
  *" gone "*) echo 'Error from server (NotFound): not found' >&2; exit 1 ;;
  *) echo '{"items":[]}' ;;
esac
KUBECTL
chmod +x "${TMP}/bin/kubectl"
PATH="${TMP}/bin:${PATH}" OUT_DIR="${TMP}/race" bash "${A}/collect.sh" > "${TMP}/race.log" || fail "collect.sh: $(cat "${TMP}/race.log")"
[ -z "$(find "${TMP}/race/manifests" -type f)" ] || fail "left a file: $(find "${TMP}/race/manifests" -type f)"
python3 -I "${A}/export.py" --input "${TMP}/race" --output "${TMP}/race.json" > /dev/null || fail "export after a race"

echo "== export: a cluster without Kubescape CRDs still exports Trivy findings"
mkdir -p "${TMP}/bin" "${TMP}/nocrd"
cp "${F}/collected/trivy.json" "${TMP}/trivy-fixture.json"
cat > "${TMP}/bin/kubectl" <<KUBECTL
#!/usr/bin/env bash
case "\$*" in
  *vulnerabilityreports.aquasecurity.github.io*) cat "${TMP}/trivy-fixture.json" ;;
  *) echo "error: the server doesn't have a resource type \"x\"" >&2; exit 1 ;;
esac
KUBECTL
chmod +x "${TMP}/bin/kubectl"
PATH="${TMP}/bin:${PATH}" OUT_DIR="${TMP}/nocrd" bash "${A}/collect.sh" > "${TMP}/nocrd.log" || fail "collect.sh failed without CRDs: $(cat "${TMP}/nocrd.log")"
python3 -I "${A}/export.py" --input "${TMP}/nocrd" --output "${TMP}/nocrd.json" > /dev/null

echo "== collect: any other kubectl error fails instead of exporting nothing"
cat > "${TMP}/bin/kubectl" <<'KUBECTL'
#!/usr/bin/env bash
echo 'error: You must be logged in to the server (Unauthorized)' >&2; exit 1
KUBECTL
if PATH="${TMP}/bin:${PATH}" OUT_DIR="${TMP}/unauth" bash "${A}/collect.sh" > "${TMP}/unauth.log" 2>&1; then
  fail "collect.sh hid an Unauthorized error"
fi
grep -q '::error.*Unauthorized' "${TMP}/unauth.log" || fail "no ::error for Unauthorized: $(cat "${TMP}/unauth.log")"
[ "$(jq '([.entries[] | select(.source == "trivy-operator")] | length > 0) and ([.entries[] | select(.relevant != "unknown")] | length == 0)' "${TMP}/nocrd.json")" = "true" ] \
  || fail "export without Kubescape"

echo "== export feeds the EPSS/KEV override's runtime-relevance-file format"
[ "$(jq '[.entries[] | select(.relevant == false) | has("package") and has("cve")] | all' "${TMP}/export.json")" = "true" ] || fail "fields"

NOW=(--now 2026-10-15T12:00:00Z)

echo "== annotate: any image (loaded or unknown, never not-loaded)"
GITHUB_OUTPUT="${TMP}/out" python3 -I "${A}/annotate.py" --sarif "${F}/scan.sarif" --export "${F}/export.json" --output "${TMP}/any.sarif" "${NOW[@]}" > /dev/null
[ "$(r CVE-2023-0001 '.properties["runtime-relevant"]' any)" = "true" ] || fail "loaded package"
[ "$(r CVE-2023-0002 '.properties["runtime-relevant"]' any)" = "unknown" ] || fail "not-loaded without an image must be unknown"
[ "$(r CVE-2023-0002 '.properties.tags // [] | join(",")' any)" = "" ] || fail "not-loaded tag without an image"
[ "$(r CVE-2023-0003 '.properties["runtime-relevant"]' any)" = "true" ] || fail "loaded in one workload must win"
[ "$(r CVE-2023-0004 '.properties["runtime-relevant"]' any)" = "unknown" ] || fail "unknown"
[ "$(r CVE-2023-9999 '.properties // {} | has("runtime-relevant")' any)" = "false" ] || fail "CVE absent from export annotated"
[ "$(r DS002 '.properties // {} | has("runtime-relevant")' any)" = "false" ] || fail "non-CVE annotated"
grep -qx 'not-loaded=0' "${TMP}/out" || fail "not-loaded output: $(cat "${TMP}/out")"

echo "== annotate: one image"
GITHUB_OUTPUT="${TMP}/out1" python3 -I "${A}/annotate.py" --sarif "${F}/scan.sarif" --export "${F}/export.json" --output "${TMP}/one.sarif" --image sha256:aaaa "${NOW[@]}" > /dev/null
[ "$(r CVE-2023-0002 '.properties["runtime-relevant"]' one)" = "false" ] || fail "not-loaded package"
[ "$(r CVE-2023-0002 '.properties.tags | join(",")' one)" = "runtime:not-loaded" ] || fail "not-loaded tag"
[ "$(r CVE-2023-0002-libxml2 '.properties["runtime-relevant"]' one)" = "false" ] || fail "grype-style rule id"
[ "$(r CVE-2023-0002-libxml2 '.properties.tags | join(",")' one)" = "runtime:not-loaded,security" ] || fail "existing tags kept"
[ "$(r CVE-2023-0003 '.properties["runtime-relevant"]' one)" = "false" ] || fail "image filter"
[ "$(r CVE-2023-0004 '.properties // {} | has("runtime-relevant")' one)" = "false" ] || fail "other image leaked"
grep -qx 'not-loaded=3' "${TMP}/out1" || fail "not-loaded output: $(cat "${TMP}/out1")"

echo "== annotate: a stale export marks nothing not-loaded"
python3 -I "${A}/annotate.py" --sarif "${F}/scan.sarif" --export "${F}/export.json" --output "${TMP}/stale.sarif" --image sha256:aaaa \
  --now 2026-10-20T00:00:00Z > "${TMP}/stale.log"
[ "$(r CVE-2023-0002 '.properties["runtime-relevant"]' stale)" = "unknown" ] || fail "stale export downgraded"
grep -q '::warning.*older than 3 days' "${TMP}/stale.log" || fail "no stale warning"

echo "== annotate: package matching, false with unknown, a package not in the export, no package, tags: null"
jq -n '{schema_version: 1, generated_at: "2026-10-15T03:00:00Z", entries: [
  {image: "sha256:aaaa", cve: "CVE-2024-0001", package: "libfoo", relevant: false},
  {image: "sha256:aaaa", cve: "CVE-2024-0001", package: "libbar", relevant: true},
  {image: "sha256:aaaa", cve: "CVE-2024-0002", package: "libbaz", relevant: false},
  {image: "sha256:aaaa", cve: "CVE-2024-0002", package: "libbaz", relevant: "unknown"},
  {image: "sha256:aaaa", cve: "CVE-2024-0003", package: "libqux", relevant: false}
]}' > "${TMP}/edge-export.json"
jq -n '{runs: [{results: [
  {ruleId: "CVE-2024-0001", message: {text: "Package: libfoo"}},
  {ruleId: "CVE-2024-0001", message: {text: "Package: libbar"}},
  {ruleId: "CVE-2024-0002", message: {text: "Package: libbaz"}},
  {ruleId: "CVE-2024-0003", message: {text: "Package: zlib1g"}},
  {ruleId: "CVE-2024-0003", message: {text: "no package here"}},
  {ruleId: "CVE-2024-0003-libqux", message: {text: "x"}, properties: {tags: null}}
]}]}' > "${TMP}/edge-in.sarif"
python3 -I "${A}/annotate.py" --sarif "${TMP}/edge-in.sarif" --export "${TMP}/edge-export.json" --output "${TMP}/edge.sarif" \
  --image sha256:aaaa "${NOW[@]}" > /dev/null
n() { jq -c ".runs[0].results[$1].properties // {}" "${TMP}/edge.sarif"; }
[ "$(n 0 | jq -r '.["runtime-relevant"]')" = "false" ] || fail "libfoo: $(n 0)"
[ "$(n 1 | jq -r '.["runtime-relevant"]')" = "true" ] || fail "libbar must not take libfoo's verdict: $(n 1)"
[ "$(n 2 | jq -r '.["runtime-relevant"]')" = "unknown" ] || fail "false plus unknown: $(n 2)"
[ "$(n 3 | jq 'has("runtime-relevant")')" = "false" ] || fail "other package's verdict applied: $(n 3)"
[ "$(n 4 | jq -r '.["runtime-relevant"]')" = "unknown" ] || fail "no-package result marked: $(n 4)"
[ "$(n 5 | jq -r '.tags | join(",")')" = "runtime:not-loaded" ] || fail "tags: null: $(n 5)"

echo "== deploy.sh: a values-file path is one Helm argument and cannot smuggle an option"
D="${HERE}/../../.github/actions/runtime-scanners/deploy.sh"
mkdir -p "${TMP}/bin"
# Stubs: curl writes a fixed chart, kubectl does nothing, helm records its argv one per line.
cat > "${TMP}/bin/curl" <<'SH'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do [ "$1" = -o ] && { echo chart > "$2"; shift; }; shift; done
SH
printf '#!/usr/bin/env bash\nexit 0\n' > "${TMP}/bin/kubectl"
cat > "${TMP}/bin/helm" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "${HELM_LOG}"
SH
chmod +x "${TMP}/bin/"*
SUM="$(echo chart | sha256sum | cut -d' ' -f1)"
deploy() {  # <trivy values> <kubescape values>
  PATH="${TMP}/bin:${PATH}" HELM_LOG="${TMP}/helm.log" NAMESPACE=ns NAMESPACE_LABELS='' CLUSTER_NAME=c TRIVY_VERSION=1 KUBESCAPE_VERSION=1 \
    TRIVY_SHA256="${SUM}" KUBESCAPE_SHA256="${SUM}" TRIVY_VALUES="$1" KUBESCAPE_VALUES="$2" bash "${D}" > "${TMP}/deploy.log" 2>&1
}
: > "${TMP}/helm.log"
deploy $'v.yaml\n--post-renderer=/tmp/x' '' && fail "LF in trivy-operator-values accepted"
deploy '' $'v.yaml\r' && fail "CR in kubescape-values accepted"
grep -q 'control character' "${TMP}/deploy.log" || fail "no control-character error: $(cat "${TMP}/deploy.log")"
[ ! -s "${TMP}/helm.log" ] || fail "helm ran after a rejected values path"
deploy 'my values.yaml' '-x.yaml' || fail "plain values paths rejected: $(cat "${TMP}/deploy.log")"
grep -qx -- '--values=my values.yaml' "${TMP}/helm.log" || fail "trivy values not one argument: $(cat "${TMP}/helm.log")"
grep -qx -- '--values=-x.yaml' "${TMP}/helm.log" || fail "kubescape values not one argument: $(cat "${TMP}/helm.log")"
grep -q -- '--post-renderer' "${TMP}/helm.log" && fail "option smuggled"

echo "all runtime-relevance checks passed"
