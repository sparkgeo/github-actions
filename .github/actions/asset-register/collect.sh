#!/usr/bin/env bash
# Usage: collect.sh <org> <dir>   (needs gh, with GH_TOKEN able to read the org)
#
# Downloads the asset-inventory-latest release (inventory.json, SHA256SUMS) of
# every non-archived repository of <org> into <dir>/<repo name>/, checks the
# inventory against SHA256SUMS, and records the default branch's last commit
# time in head.txt next to it (rollup.py measures staleness against it).
# Writes <dir>/collect.json: listed, collected, no_release and every skipped
# repository with its reason. A repository without the release is counted,
# not skipped; any other download or checksum failure is a skip.
# Exits non-zero only when the repository list cannot be read or is empty, so
# a broken listing can never publish an empty register.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: collect.sh <org> <dir>" >&2; exit 2; }
ORG="$1"
DIR="$2"
T="${COLLECT_TIMEOUT:-60}"  # seconds per gh call
mkdir -p "${DIR}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

one_line() { tr '\r\n' '  ' | sed 's/ *$//' | cut -c1-300; }

if ! timeout "${T}" gh repo list "${ORG}" --limit 1000 --no-archived --json nameWithOwner \
    --jq '.[].nameWithOwner' > "${WORK}/repos" 2> "${WORK}/err"; then
  echo "::error title=asset-register::cannot list the repositories of ${ORG}: $(one_line < "${WORK}/err")"
  exit 1
fi
sort -o "${WORK}/repos" "${WORK}/repos"
listed="$(grep -c . "${WORK}/repos" || true)"
if [ "${listed}" -ge 1000 ]; then
  echo "::warning title=asset-register::${ORG} has 1000 or more repositories; only the first 1000 are read"
fi
if [ "${listed}" -eq 0 ]; then
  echo "::error title=asset-register::no repositories listed for ${ORG}; check the token's installation"
  exit 1
fi

collected=0
no_release=0
: > "${WORK}/skipped"
skip() {  # <repo> <reason>
  printf '%s\t%s\n' "$1" "$2" >> "${WORK}/skipped"
  echo "::warning title=asset-register::$1: $2; skipped"
  rm -rf "${DIR:?}/${1#*/}"
}

while IFS= read -r repo; do
  [ -n "${repo}" ] || continue
  name="${repo#*/}"
  mkdir -p "${DIR}/${name}"
  # One call per repository: most have no release, and the org has hundreds of repositories.
  if ! timeout "${T}" gh release download asset-inventory-latest -R "${repo}" -D "${DIR}/${name}" --clobber \
      -p inventory.json -p SHA256SUMS 2> "${WORK}/err"; then
    if grep -qi 'release not found' "${WORK}/err"; then
      no_release=$((no_release + 1))
      rm -rf "${DIR:?}/${name}"
    else
      skip "${repo}" "download failed: $(one_line < "${WORK}/err")"
    fi
    continue
  fi
  # SHA256SUMS is repository-controlled: read only its one inventory.json line and
  # hash that file ourselves, never a path the file names (/dev/zero would block).
  inv="${DIR}/${name}/inventory.json"
  sums="${DIR}/${name}/SHA256SUMS"
  want=""
  if [ -f "${sums}" ] && [ ! -L "${sums}" ]; then
    want="$(awk '$2 == "inventory.json" || $2 == "*inventory.json" { print $1 }' "${sums}")"
  fi
  if [ -L "${inv}" ] || [ ! -f "${inv}" ] || ! [[ "${want}" =~ ^[0-9a-f]{64}$ ]] \
      || [ "$(timeout "${T}" sha256sum < "${inv}" | cut -d' ' -f1)" != "${want}" ]; then
    skip "${repo}" "inventory.json does not match SHA256SUMS"
    continue
  fi
  # Best effort: an empty repository or an API error leaves staleness measured from now.
  timeout "${T}" gh api "repos/${repo}/commits?per_page=1" --jq '.[0].commit.committer.date' \
    > "${DIR}/${name}/head.txt" 2> /dev/null || rm -f "${DIR}/${name}/head.txt"
  collected=$((collected + 1))
  echo "${repo}: collected"
done < "${WORK}/repos"

jq -n --arg org "${ORG}" --argjson listed "${listed}" --argjson collected "${collected}" \
  --argjson no_release "${no_release}" --rawfile skipped "${WORK}/skipped" \
  '{org: $org, listed: $listed, collected: $collected, no_release: $no_release,
    skipped: [$skipped | split("\n")[] | select(length > 0) | split("\t") | {repo: .[0], reason: .[1]}]}' \
  > "${DIR}/collect.json"
echo "${listed} repositories listed, ${collected} inventories collected, ${no_release} without a release, $(grep -c . "${WORK}/skipped" || true) skipped"
