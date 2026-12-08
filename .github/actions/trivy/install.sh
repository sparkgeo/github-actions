#!/usr/bin/env bash
# Installs trivy to ${RUNNER_TEMP}/trivy. Shared by the trivy (package scan)
# and trivy-image composites. Inputs via env: TRIVY_VERSION (X.Y.Z) and
# TRIVY_SHA256 (of trivy_<version>_Linux-64bit.tar.gz). The archive is
# checked against that recorded sha256, not the release's checksum file:
# trivy releases have been tampered with before. x64 only.
set -euo pipefail
[ "${RUNNER_ARCH}" = "X64" ] || { echo "::error title=trivy::x64 runners only (got ${RUNNER_ARCH})"; exit 1; }
[[ "${TRIVY_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error title=trivy::version must be X.Y.Z"; exit 1; }
TMP="$(mktemp -d)"
TARBALL="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
curl -sSfL --retry 3 --max-time 120 -o "${TMP}/${TARBALL}" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TARBALL}"
echo "${TRIVY_SHA256}  ${TMP}/${TARBALL}" | sha256sum -c -
tar -xzf "${TMP}/${TARBALL}" -C "${TMP}" trivy
# Install to RUNNER_TEMP and invoke by absolute path; avoids GITHUB_PATH.
install "${TMP}/trivy" "${RUNNER_TEMP}/trivy"
"${RUNNER_TEMP}/trivy" --version | head -1
