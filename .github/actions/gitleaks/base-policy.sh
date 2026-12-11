#!/usr/bin/env bash
# On a pull request the head's .gitleaks.toml and .gitleaksignore are written
# by the PR itself, so a PR could allowlist its own secret. This copies both
# from the base commit into <out-dir> and prints the config path to use
# (empty when the base has none: the caller then pins the default rules).
#   base-policy.sh <base-sha> <config-path> <out-dir>
set -euo pipefail
base="$1" config="$2" out="$3"
[[ "${base}" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || { echo "::error title=gitleaks::base SHA '${base}' is not a commit id" >&2; exit 1; }
mkdir -p "${out}"
# The ignore file is always written, empty if the base has none, so gitleaks never reads the head's.
git show "${base}:./.gitleaksignore" > "${out}/.gitleaksignore" 2>/dev/null || : > "${out}/.gitleaksignore"
if git cat-file -e "${base}:./${config#./}" 2>/dev/null; then
  git show "${base}:./${config#./}" > "${out}/gitleaks.toml"
  echo "${out}/gitleaks.toml"
elif [ -f "${config}" ]; then
  echo "::warning title=gitleaks::${config} is not in the base commit, so this PR's copy is ignored; it applies once merged" >&2
fi
