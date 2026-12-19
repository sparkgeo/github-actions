#!/usr/bin/env bash
# Checks the field-cage pin in .github/actions/egress-filter/lib.js against the
# release's checksums.txt, after verifying that file's cosign signature (#306).
# Needs node, curl and cosign (on PATH or in $COSIGN).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB="${ROOT}/.github/actions/egress-filter/lib.js"
COSIGN="${COSIGN:-cosign}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

VERSION="$(node -e 'console.log(require(process.argv[1]).FIELD_CAGE.version)' "${LIB}")"
[[ "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::unexpected field-cage version '${VERSION}'"; exit 1; }
BASE="https://github.com/takihito/field-cage/releases/download/${VERSION}"
curl -fsSL --retry 3 --retry-all-errors -o "${TMP}/checksums.txt" "${BASE}/checksums.txt"
curl -fsSL --retry 3 --retry-all-errors -o "${TMP}/checksums.txt.bundle" "${BASE}/checksums.txt.bundle"

"${COSIGN}" verify-blob \
  --bundle "${TMP}/checksums.txt.bundle" \
  --certificate-identity "https://github.com/takihito/field-cage/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${TMP}/checksums.txt"

# Every pinned asset must appear in the signed file with the same sha256.
# shellcheck disable=SC2016  # JavaScript template literals, not shell expansion
node -e '
  const fs = require("node:fs");
  const { FIELD_CAGE } = require(process.argv[1]);
  const lines = fs.readFileSync(process.argv[2], "utf8").split("\n");
  let bad = 0;
  for (const [arch, a] of Object.entries(FIELD_CAGE.assets)) {
    if (lines.includes(`${a.sha256}  ${a.name}`)) console.log(`ok: ${arch} ${a.name} ${a.sha256}`);
    else { console.log(`::error title=egress-filter::${a.name} sha256 ${a.sha256} is not in the signed checksums.txt of ${FIELD_CAGE.version}`); bad = 1; }
  }
  process.exit(bad);
' "${LIB}" "${TMP}/checksums.txt"
