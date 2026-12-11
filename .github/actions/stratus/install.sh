#!/usr/bin/env bash
# Install the pinned Stratus Red Team release (issue #178) and verify it
# against the SHA-256 pinned here, not the release's own checksums.txt.
# Env: RUNNER_ARCH (X64 or ARM64), DEST (directory to put `stratus` in).
# Bump: new version and both hashes from that release's checksums.txt, after
# the 7-day cooldown (docs/approved-actions.md, pinned binary tooling).
set -euo pipefail
VERSION=2.38.2
case "${RUNNER_ARCH:-X64}" in
  X64)   ASSET=stratus-red-team_Linux_x86_64.tar.gz; SHA=2e2448f42dc5ab44aaef602ed2a8d9b7220a82f987d2a06620cf341a192873b4 ;;
  ARM64) ASSET=stratus-red-team_Linux_arm64.tar.gz;  SHA=20cd30efdbe1e1e6335bbb31dd0e17ba8395e9951693eb91b1fa4d2a8430c252 ;;
  *) echo "::error title=stratus::unsupported runner architecture ${RUNNER_ARCH}"; exit 1 ;;
esac
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
curl -fsSL --retry 3 -o "${TMP}/${ASSET}" "https://github.com/DataDog/stratus-red-team/releases/download/v${VERSION}/${ASSET}"
echo "${SHA}  ${TMP}/${ASSET}" | sha256sum -c --quiet - || { echo "::error title=stratus::${ASSET} does not match the pinned SHA-256"; exit 1; }
mkdir -p "${DEST}"
tar -xzf "${TMP}/${ASSET}" -C "${TMP}" stratus
install -m 0755 "${TMP}/stratus" "${DEST}/stratus"
echo "stratus ${VERSION} installed in ${DEST}"
