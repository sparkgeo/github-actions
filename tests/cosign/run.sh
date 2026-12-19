#!/usr/bin/env bash
# Checks cosign.sh (the script behind .github/actions/cosign) in verify mode
# against a public image that Chainguard signs keylessly from GitHub Actions.
# Needs cosign on PATH or in $COSIGN, docker buildx, jq, and network access
# to cgr.dev and Sigstore (rekor, tuf-repo-cdn).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${HERE}/../../.github/actions/cosign/cosign.sh"
COSIGN="${COSIGN:-cosign}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

IMAGE_TAG="cgr.dev/chainguard/static:latest"
IDENTITY='^https://github\.com/chainguard-images/images/\.github/workflows/release\.yaml@refs/heads/main$'
SOURCE_REPO="chainguard-images/images"
SOURCE_REF="refs/heads/main"

run() {  # <mode> <image> <identity-regexp> [repository] [ref]; env RUN_COSIGN, ISSUER
  rm -f "${TMP}/out" "${TMP}/summary"
  touch "${TMP}/out" "${TMP}/summary"
  set +e
  COSIGN="${RUN_COSIGN:-${COSIGN}}" MODE="$1" IMAGE="$2" IDENTITY_REGEXP="$3" CERT_REPOSITORY="${4-${SOURCE_REPO}}" CERT_REF="${5-${SOURCE_REF}}" \
    OIDC_ISSUER="${ISSUER:-https://token.actions.githubusercontent.com}" \
    GITHUB_OUTPUT="${TMP}/out" GITHUB_STEP_SUMMARY="${TMP}/summary" \
    bash "${SCRIPT}" > "${TMP}/log" 2>&1
  rc=$?
  set -e
}

# Offline checks with a stub cosign: no network, OIDC or signature format.
STUB="${TMP}/cosign-stub"
cat > "${STUB}" <<'EOF'
#!/usr/bin/env bash
case "${STUB_MODE}" in
  fail) echo "stub failure" >&2; exit 1 ;;
  legacy) echo '[{"optional":{"Subject":"https://github.com/o/r/.github/workflows/w.yml@refs/heads/main"}}]' ;;
  bundle) echo '[{"critical":{}}]' ;;
  garbage) echo 'not json' ;;
esac
EOF
chmod +x "${STUB}"
FAKE="registry.example/o/r@sha256:$(printf '%064d' 0)"
STUB_ID='^https://github\.com/o/r/'

echo "== stub: sign failure exits 1 with an annotation"
STUB_MODE=fail RUN_COSIGN="${STUB}" run sign "${FAKE}" ""
[ "${rc}" -eq 1 ] || fail "sign failure: expected rc 1, got ${rc}"
grep -q "^::error title=cosign::signing failed for ${FAKE}" "${TMP}/log" || fail "sign failure: annotation"

echo "== stub: legacy signature reports the subject"
STUB_MODE=legacy RUN_COSIGN="${STUB}" run verify "${FAKE}" "${STUB_ID}" o/r
[ "${rc}" -eq 0 ] || { cat "${TMP}/log"; fail "legacy: expected rc 0, got ${rc}"; }
grep -qx 'identity=https://github.com/o/r/.github/workflows/w.yml@refs/heads/main' "${TMP}/out" || fail "legacy: identity output"

echo "== stub: bundle signature passes with an empty identity"
STUB_MODE=bundle RUN_COSIGN="${STUB}" run verify "${FAKE}" "${STUB_ID}" o/r
[ "${rc}" -eq 0 ] || fail "bundle: expected rc 0, got ${rc}"
grep -qx 'identity=' "${TMP}/out" || fail "bundle: identity output should be empty"
grep -q 'subject not reported' "${TMP}/summary" || fail "bundle: summary"

echo "== stub: unparsable verify output still passes (verify already succeeded)"
STUB_MODE=garbage RUN_COSIGN="${STUB}" run verify "${FAKE}" "${STUB_ID}" o/r
[ "${rc}" -eq 0 ] || fail "garbage: expected rc 0, got ${rc}"

echo "== unanchored identity regexp rejected"
STUB_MODE=legacy RUN_COSIGN="${STUB}" run verify "${FAKE}" '.*' o/r
[ "${rc}" -eq 2 ] || fail "unanchored: expected rc 2, got ${rc}"
grep -q '::error title=cosign::certificate-identity-regexp must be anchored' "${TMP}/log" || fail "unanchored: annotation"

echo "== malformed digests rejected"
for bad in "registry.example/o/r@sha256:abc" $'registry.example/o/r@sha256:'"$(printf '%064d' 0)"$'\n::warning::x' "registry.example/o/r:tag"; do
  STUB_MODE=legacy RUN_COSIGN="${STUB}" run sign "${bad}" ""
  [ "${rc}" -eq 2 ] || fail "malformed digest '${bad}': expected rc 2, got ${rc}"
  grep -q '^::warning::x' "${TMP}/log" && fail "malformed digest: workflow command injected"
done

# Resolve the tag to a digest reference once; the script only accepts digests.
DIGEST="$(docker buildx imagetools inspect "${IMAGE_TAG}" --format '{{json .Manifest}}' | jq -r .digest)"
IMAGE="cgr.dev/chainguard/static@${DIGEST}"
case "${IMAGE}" in
  cgr.dev/chainguard/static@sha256:*) ;;
  *) fail "could not resolve ${IMAGE_TAG} to a digest (got '${IMAGE}')" ;;
esac

echo "== verify: matching identity passes"
run verify "${IMAGE}" "${IDENTITY}"
[ "${rc}" -eq 0 ] || { cat "${TMP}/log"; fail "verify: expected rc 0, got ${rc}"; }
# The subject is reported for legacy-format signatures only (empty for bundles).
grep -qE '^identity=(https://github\.com/chainguard-images/images/\.github/workflows/release\.yaml@refs/heads/main)?$' "${TMP}/out" || fail "verify: identity output"
grep -q 'chainguard-images/images' "${TMP}/summary" || fail "verify: summary names the signer"

echo "== verify: wrong source repository fails (same identity, other caller)"
run verify "${IMAGE}" "${IDENTITY}" "nobody/images"
[ "${rc}" -eq 1 ] || fail "wrong repository: expected rc 1, got ${rc}"

echo "== verify: wrong source ref fails"
run verify "${IMAGE}" "${IDENTITY}" "${SOURCE_REPO}" "refs/heads/not-main"
[ "${rc}" -eq 1 ] || fail "wrong ref: expected rc 1, got ${rc}"

echo "== verify: empty ref skips the ref check"
run verify "${IMAGE}" "${IDENTITY}" "${SOURCE_REPO}" ""
[ "${rc}" -eq 0 ] || { cat "${TMP}/log"; fail "empty ref: expected rc 0, got ${rc}"; }

echo "== verify without source repository rejected"
run verify "${IMAGE}" "${IDENTITY}" ""
[ "${rc}" -eq 2 ] || fail "no repository: expected rc 2, got ${rc}"
grep -q '::error title=cosign::certificate-github-workflow-repository is required' "${TMP}/log" || fail "no repository: error annotation"

echo "== verify: wrong issuer fails"
ISSUER="https://accounts.google.com" run verify "${IMAGE}" "${IDENTITY}"
[ "${rc}" -eq 1 ] || fail "wrong issuer: expected rc 1, got ${rc}"

echo "== verify: wrong identity fails"
run verify "${IMAGE}" '^https://github\.com/nobody/'
[ "${rc}" -eq 1 ] || fail "wrong identity: expected rc 1, got ${rc}"
grep -q "^::error title=cosign::signature verification failed for ${IMAGE}" "${TMP}/log" || fail "wrong identity: error annotation"
grep -q '^identity=$' "${TMP}/out" || fail "wrong identity: identity output should be empty"
# Prove the identity caused the failure, not a network or registry error.
# Legacy signatures and Sigstore bundles word the mismatch differently.
grep -qE 'none of the expected identities matched|no matching CertificateIdentity found' "${TMP}/log" \
  || { cat "${TMP}/log"; fail "wrong identity: cosign mismatch message"; }

echo "== tag reference rejected"
run verify "${IMAGE_TAG}" "${IDENTITY}"
[ "${rc}" -eq 2 ] || fail "tag ref: expected rc 2, got ${rc}"
grep -q '::error title=cosign::image must be a digest reference' "${TMP}/log" || fail "tag ref: error annotation"

echo "== verify without identity rejected"
run verify "${IMAGE}" ""
[ "${rc}" -eq 2 ] || fail "no identity: expected rc 2, got ${rc}"

echo "== unknown mode rejected"
run attest "${IMAGE}" "${IDENTITY}"
[ "${rc}" -eq 2 ] || fail "unknown mode: expected rc 2, got ${rc}"
grep -q "::error title=cosign::mode must be sign or verify" "${TMP}/log" || fail "unknown mode: error annotation"

echo "PASS"
