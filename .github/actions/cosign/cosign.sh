#!/usr/bin/env bash
# Sign or verify a container image with cosign (Sigstore keyless).
#
# Env: COSIGN (binary path), MODE (sign|verify), IMAGE (digest reference,
# registry/repo@sha256:...), IDENTITY_REGEXP, OIDC_ISSUER, CERT_REPOSITORY
# (required) and CERT_REF (optional) for verify.
# Outputs: identity (the signer's certificate subject on a successful verify
# of a legacy-format signature; empty for bundle-format signatures and on
# failure. The identity regexp is enforced either way).
# Exit: 0 ok, 1 signing/verification failed, 2 bad input.
set -euo pipefail

: "${COSIGN:?}" "${MODE:?}" "${IMAGE:?}"
GITHUB_OUTPUT="${GITHUB_OUTPUT:-/dev/null}"
GITHUB_STEP_SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
# Escape caller values in workflow-command data (%, CR, LF).
esc() { local v="${1//%/%25}"; v="${v//$'\r'/%0D}"; printf '%s' "${v//$'\n'/%0A}"; }

case "${MODE}" in
  sign|verify) ;;
  *) echo "::error title=cosign::mode must be sign or verify, got '$(esc "${MODE}")'"; exit 2 ;;
esac
if ! [[ "${IMAGE}" =~ ^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "::error title=cosign::image must be a digest reference (registry/repo@sha256:<64 hex>), got '$(esc "${IMAGE}")'"; exit 2
fi

if [ "${MODE}" = "sign" ]; then
  echo "Signing ${IMAGE}"
  if ! "${COSIGN}" sign --yes "${IMAGE}"; then
    echo "::error title=cosign::signing failed for $(esc "${IMAGE}")"
    exit 1
  fi
  {
    echo "### Container sign (cosign)"
    echo
    echo "Signed \`${IMAGE}\` keylessly; the signature is stored next to the image in the registry."
  } >> "${GITHUB_STEP_SUMMARY}"
  echo "identity=" >> "${GITHUB_OUTPUT}"
  exit 0
fi

if [ -z "${IDENTITY_REGEXP:-}" ]; then
  echo "::error title=cosign::certificate-identity-regexp is required for verify"
  exit 2
fi
# cosign matches the regexp anywhere in the identity unless it is anchored.
case "${IDENTITY_REGEXP}" in
  '^'?*) ;;
  *) echo "::error title=cosign::certificate-identity-regexp must be anchored with ^, got '$(esc "${IDENTITY_REGEXP}")'"; exit 2 ;;
esac
# The identity alone does not say who called a reusable signing workflow:
# any repository calling container-sign.yml gets the same identity.
if [ -z "${CERT_REPOSITORY:-}" ]; then
  echo "::error title=cosign::certificate-github-workflow-repository is required for verify (owner/repo of the signing run)"
  exit 2
fi
args=(--certificate-identity-regexp "${IDENTITY_REGEXP}" --certificate-github-workflow-repository "${CERT_REPOSITORY}")
[ -n "${CERT_REF:-}" ] && args+=(--certificate-github-workflow-ref "${CERT_REF}")
OIDC_ISSUER="${OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

echo "Verifying $(esc "${IMAGE}") (identity ~ $(esc "${IDENTITY_REGEXP}"), repository $(esc "${CERT_REPOSITORY}"), ref $(esc "${CERT_REF:-any}"), issuer $(esc "${OIDC_ISSUER}"))"
set +e
RESULT="$("${COSIGN}" verify "${args[@]}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --output json "${IMAGE}" 2> >(sed 's/^/cosign: /' >&2))"
rc=$?
set -e
if [ "${rc}" -ne 0 ]; then
  # rc != 0 also covers registry auth and Sigstore outages: see the cosign: lines.
  echo "::error title=cosign::$(esc "signature verification failed for ${IMAGE} (cosign rc ${rc}: no signature from an identity matching ${IDENTITY_REGEXP} for repository ${CERT_REPOSITORY}${CERT_REF:+ at ${CERT_REF}} issued by ${OIDC_ISSUER}, or the registry or Sigstore could not be read; see the cosign: lines above)")"
  echo "identity=" >> "${GITHUB_OUTPUT}"
  exit 1
fi

# cosign only includes the certificate subject in its output for legacy
# (pre-bundle) signatures; for the Sigstore bundle format cosign v3 signs
# with by default, the subject is absent, although the identity regexp was
# still enforced above. Report what we have.
# Verification already passed; unparsable output only loses the subject.
IDENTITY="$(jq -r '.[0].optional.Subject // ""' <<< "${RESULT}" 2>/dev/null || true)"
if [ -n "${IDENTITY}" ]; then
  SIGNER="${IDENTITY}"
  echo "Verified: signed by $(esc "${IDENTITY}")"
else
  SIGNER="an identity matching ${IDENTITY_REGEXP} (subject not reported for bundle-format signatures)"
  echo "Verified: signed by $(esc "${SIGNER}")"
fi
{
  echo "### Container verify (cosign)"
  echo
  echo "| Image | Signer | Repository | Ref | Issuer |"
  echo "|-------|--------|------------|-----|--------|"
  echo "| \`${IMAGE}\` | \`${SIGNER}\` | \`${CERT_REPOSITORY}\` | \`${CERT_REF:-any}\` | \`${OIDC_ISSUER}\` |"
} >> "${GITHUB_STEP_SUMMARY}"
echo "identity=${IDENTITY}" >> "${GITHUB_OUTPUT}"
