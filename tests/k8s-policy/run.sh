#!/usr/bin/env bash
# Checks the bundled Rego policies and gate.sh against recorded fixtures.
# Needs conftest on PATH or in $CONFTEST, plus jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${HERE}/../../.github/actions/k8s-policy"
POLICIES="${ACTION}/policies"
GATE="${ACTION}/gate.sh"
CONFTEST="${CONFTEST:-conftest}"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

run_gate() {  # <results> <fail-on-severity> [render-failed] [render-dir]
  rm -f "${TMP}/out" "${TMP}/summary"
  touch "${TMP}/out" "${TMP}/summary"
  set +e
  RESULTS="$1" FAIL_ON="$2" RENDER_FAILED="${3:-0}" RENDER_DIR="${4:-rendered}" \
    GITHUB_OUTPUT="${TMP}/out" GITHUB_STEP_SUMMARY="${TMP}/summary" \
    bash "${GATE}" > "${TMP}/log" 2>&1
  rc=$?
  set -e
}

# --- Policies: evaluate fixture manifests and assert on the exact set of messages
policy_msgs() {  # <manifest> [extra conftest args]
  local m="$1"; shift
  "${CONFTEST}" test --all-namespaces -p "${POLICIES}" -o json --no-fail "$@" "${m}" \
    | jq -r '.[] | .failures[]? | .msg' | sort
}

echo "== policies: insecure manifest denies"
policy_msgs "${FIX}/manifests/insecure.yaml" > "${TMP}/msgs"
cat > "${TMP}/want" <<'WANT'
CronJob/nightly container job: must run as non-root (securityContext.runAsNonRoot: true on the pod or the container)
CronJob/nightly container job: must set resources.requests.cpu, resources.requests.memory, resources.limits.memory (missing: requests.cpu, requests.memory, limits.memory)
Deployment/web container app: image "nginx:latest" is not from an allowed registry (ghcr.io/sparkgeo/**, cgr.dev/chainguard/**, *.dkr.ecr.*.amazonaws.com/**)
Deployment/web container app: image "nginx:latest" uses the latest tag or no tag; pin a tag or digest
Deployment/web container app: must run as non-root (securityContext.runAsNonRoot: true on the pod or the container)
Deployment/web container app: must set resources.requests.cpu, resources.requests.memory, resources.limits.memory (missing: requests.cpu, requests.memory, limits.memory)
Deployment/web container app: securityContext.privileged must not be true
Deployment/web container init: image "busybox" is not from an allowed registry (ghcr.io/sparkgeo/**, cgr.dev/chainguard/**, *.dkr.ecr.*.amazonaws.com/**)
Deployment/web container init: image "busybox" uses the latest tag or no tag; pin a tag or digest
Deployment/web container init: must not run as root (securityContext.runAsUser: 0)
Deployment/web container init: must set resources.requests.cpu, resources.requests.memory, resources.limits.memory (missing: requests.cpu, requests.memory, limits.memory)
WANT
diff -u "${TMP}/want" "${TMP}/msgs" || fail "insecure manifest: unexpected deny set"

echo "== policies: clean manifest passes"
policy_msgs "${FIX}/manifests/clean.yaml" > "${TMP}/msgs"
[ ! -s "${TMP}/msgs" ] || fail "clean manifest produced denies: $(cat "${TMP}/msgs")"

echo "== policies: data override restricts registries"
policy_msgs "${FIX}/manifests/clean.yaml" -d "${FIX}/data" > "${TMP}/msgs"
cat > "${TMP}/want" <<'WANT'
Deployment/web container app: image "123456789012.dkr.ecr.us-west-2.amazonaws.com/web:1.4.2" is not from an allowed registry (ghcr.io)
Deployment/web container sidecar: image "cgr.dev/chainguard/static@sha256:fe55470f6bdd0c5e1a2e9b9f4c6a7f6c0a2a5c0a4f2b2e6a5d6d7c9a2b4c6e8f" is not from an allowed registry (ghcr.io)
WANT
diff -u "${TMP}/want" "${TMP}/msgs" || fail "data override: unexpected deny set"

echo "== policies: edge cases (registry forms, repository path, tag+digest, no tag, inherited root, generateName, host access)"
policy_msgs "${FIX}/manifests/edge.yaml" > "${TMP}/msgs"
cat > "${TMP}/want" <<'WANT'
DaemonSet/node-agent container agent: capability SYS_ADMIN must not be added
DaemonSet/node-agent container agent: securityContext.allowPrivilegeEscalation must not be true
DaemonSet/node-agent: hostNetwork must not be true
DaemonSet/node-agent: hostPID must not be true
DaemonSet/node-agent: volume root must not use hostPath
Job/migrate- container migrate: securityContext.privileged must not be true
Pod/edge container host-with-port: image "ghcr.io:443/sparkgeo/app:1.0" is not from an allowed registry (ghcr.io/sparkgeo/**, cgr.dev/chainguard/**, *.dkr.ecr.*.amazonaws.com/**)
Pod/edge container inherits-root: must not run as root (securityContext.runAsUser: 0)
Pod/edge container no-tag: image "ghcr.io/sparkgeo/app" uses the latest tag or no tag; pin a tag or digest
Pod/edge container other-namespace: image "ghcr.io/someone-else/app:1.0" is not from an allowed registry (ghcr.io/sparkgeo/**, cgr.dev/chainguard/**, *.dkr.ecr.*.amazonaws.com/**)
Pod/edge container port-host: image "localhost:5000/app:1.0" is not from an allowed registry (ghcr.io/sparkgeo/**, cgr.dev/chainguard/**, *.dkr.ecr.*.amazonaws.com/**)
WANT
diff -u "${TMP}/want" "${TMP}/msgs" || fail "edge manifest: unexpected deny set"

echo "== policies: malformed registry override denies instead of disabling the rule"
policy_msgs "${FIX}/manifests/clean.yaml" -d "${FIX}/data-null" | sort -u > "${TMP}/msgs"
echo 'data k8s_policy.allowed_registries must be a list of registry patterns, got null' > "${TMP}/want"
diff -u "${TMP}/want" "${TMP}/msgs" || fail "null override: unexpected deny set"

# --- gate.sh: annotations, summary, outputs, exit code
echo "== policies: required labels on every workload kind (tags.rego)"
policy_msgs "${FIX}/manifests/tags-kinds.yaml" -d "${HERE}/../../policies/tags/standard.yml" | grep ' label ' > "${TMP}/msgs" || true
for k in Deployment StatefulSet DaemonSet ReplicaSet ReplicationController Job Rollout CronJob Pod Namespace; do
  [ "$(grep -c "^${k}/bare: missing required label " "${TMP}/msgs")" = 5 ] || fail "${k} without labels: $(grep "^${k}/" "${TMP}/msgs")"
done
grep -qxF 'ReplicationController/invalid: label environment="production" is not one of dev, staging, prod, shared' "${TMP}/msgs" || fail "invalid label on ReplicationController not denied"
grep -qxF 'Rollout/malformed: label project=123 is not a string' "${TMP}/msgs" || fail "numeric label on Rollout not denied"
grep -qxF 'Rollout/malformed: label exposure=false is not a string' "${TMP}/msgs" || fail "boolean label on Rollout not denied"

echo "== gate: real conftest output on a rendered target"
mkdir -p "${TMP}/rendered/charts/web"
cp "${FIX}/manifests/insecure.yaml" "${TMP}/rendered/charts/web/helm.yaml"
"${CONFTEST}" test --all-namespaces -p "${POLICIES}" -o json --no-fail "${TMP}/rendered/charts/web/helm.yaml" > "${TMP}/real.json"
run_gate "${TMP}/real.json" high 0 "${TMP}/rendered"
[ "${rc}" -eq 1 ] || fail "real: expected rc 1, got ${rc}"
[ "$(grep -c '^::error title=k8s-policy charts/web::' "${TMP}/log")" -eq 11 ] || fail "real: expected 11 error annotations for charts/web"
grep -q '^deny-count=11$' "${TMP}/out" || fail "real: deny-count output"

echo "== gate: denies block at high"
run_gate "${FIX}/results/deny.json" high
[ "${rc}" -eq 1 ] || fail "deny: expected rc 1, got ${rc}"
[ "$(grep -c '^::error title=k8s-policy charts/web::' "${TMP}/log")" -eq 3 ] || fail "deny: expected 3 error annotations for charts/web"
grep -q '^::warning title=k8s-policy charts/web::Deployment/web: no app.kubernetes.io/name label$' "${TMP}/log" || fail "deny: missing warning annotation"
grep -q '^deny-count=3$' "${TMP}/out" || fail "deny: deny-count output"
grep -q '^warn-count=1$' "${TMP}/out" || fail "deny: warn-count output"
grep -qF '| charts/web | deny | Deployment/web container app: securityContext.privileged must not be true |' "${TMP}/summary" || fail "deny: summary row"
grep -qF '| kustomize/overlays/dev | pass | |' "${TMP}/summary" || fail "deny: summary should list the passing target"
grep -qF '| charts/web | pass |' "${TMP}/summary" && fail "deny: a target with findings must not get a pass row"

echo "== gate: none reports without blocking"
run_gate "${FIX}/results/deny.json" none
[ "${rc}" -eq 0 ] || fail "none: expected rc 0, got ${rc}"
grep -q '^deny-count=3$' "${TMP}/out" || fail "none: deny-count output"

echo "== gate: warnings block at medium, not at high"
run_gate "${FIX}/results/clean.json" high
[ "${rc}" -eq 0 ] || fail "clean/high: expected rc 0, got ${rc}"
[ "$(grep -c '^::error' "${TMP}/log")" -eq 0 ] || fail "clean/high: unexpected error annotation"
grep -q '^deny-count=0$' "${TMP}/out" || fail "clean/high: deny-count output"
run_gate "${FIX}/results/clean.json" medium
[ "${rc}" -eq 1 ] || fail "clean/medium: expected rc 1, got ${rc}"

echo "== gate: invalid fail-on-severity fails"
run_gate "${FIX}/results/clean.json" severe
[ "${rc}" -eq 1 ] || fail "invalid: expected rc 1, got ${rc}"

echo "== gate: a render failure fails even when the rest passes"
run_gate "${FIX}/results/clean.json" none 1
[ "${rc}" -eq 1 ] || fail "render-failed: expected rc 1, got ${rc}"

echo "== gate: no targets fails"
echo '[]' > "${TMP}/empty.json"
run_gate "${TMP}/empty.json" high
[ "${rc}" -eq 1 ] || fail "empty: expected rc 1, got ${rc}"
grep -q 'no charts or overlays found' "${TMP}/log" || fail "empty: missing error"

echo "== gate: one target split across namespaces gets no pass row"
cat > "${TMP}/ns.json" <<'JSON'
[
  {"filename": "rendered/charts/web/helm.yaml", "namespace": "main", "failures": [{"msg": "denied"}]},
  {"filename": "rendered/charts/web/helm.yaml", "namespace": "team", "successes": 1}
]
JSON
run_gate "${TMP}/ns.json" high
grep -qF '| charts/web | pass |' "${TMP}/summary" && fail "namespaces: unexpected pass row"

echo "== gate: messages and targets are escaped"
jq -n '[{filename: "rendered/charts/a,b/helm.yaml", namespace: "main",
  failures: [{msg: "x | y 100% \n::error::injected"}]}]' > "${TMP}/esc.json"
run_gate "${TMP}/esc.json" high
grep -qF '::error title=k8s-policy charts/a%2Cb::x | y 100%25 %0A::error::injected' "${TMP}/log" || fail "escape: annotation not escaped"
grep -q '^::error::injected' "${TMP}/log" && fail "escape: message started a second workflow command"
grep -qF '| charts/a,b | deny | x \| y 100%  ::error::injected |' "${TMP}/summary" || fail "escape: summary cell"

echo "== gate: missing results file fails with rc 2"
run_gate "${TMP}/nope.json" high
[ "${rc}" -eq 2 ] || fail "missing results: expected rc 2, got ${rc}"

echo "all k8s-policy checks passed"
