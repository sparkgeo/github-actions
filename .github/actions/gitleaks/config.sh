#!/usr/bin/env bash
# Chooses the gitleaks config for the composite (issue #98) and prints its
# path, or nothing for gitleaks' built-in defaults.
#   config.sh <config-path> <extra-config> <merged-output-path>
# extra-config set: its [[rules]] are merged on top of config-path (or the
# defaults). gitleaks allows one [extend] per file and follows [extend] two
# levels deep, silently ignoring the rest, so the merged file extends the
# repo config, and a repo config that already extends a path is used as it
# is (merging would push its useDefault past the limit and drop the default
# secret rules). A missing extra-config file is an error, not a silent skip.
set -euo pipefail
config="$1" extra="$2" merged="$3"

extends_path() {
  awk '/^[[:space:]]*\[/{s=($0 ~ /^[[:space:]]*\[extend\][[:space:]]*$/)} s && /^[[:space:]]*path[[:space:]]*=/{f=1} END{exit !f}' "$1"
}

if [ -z "${extra}" ]; then
  if [ -f "${config}" ]; then echo "${config}"; fi
  exit 0
fi
if [ ! -f "${extra}" ]; then
  echo "::error title=gitleaks::extra-config ${extra} does not exist (an actions-ref older than the file, or a typo); refusing to scan without the requested rules" >&2
  exit 1
fi
if ! grep -q '^\[\[rules\]\]' "${extra}"; then
  echo "::error title=gitleaks::extra-config ${extra} has no [[rules]] table at column 0, so nothing would be merged" >&2
  exit 1
fi
if [ -f "${config}" ] && extends_path "${config}"; then
  echo "::warning title=gitleaks::${config} already extends a path, so extra-config ${extra} is not merged (gitleaks would drop the default rules past its extend depth). Extend the PII file from ${config}, or drop that [extend] path." >&2
  echo "${config}"
  exit 0
fi
if [ -f "${config}" ]; then
  printf '[extend]\npath = "%s"\n\n' "$(realpath "${config}")" > "${merged}"
else
  printf '[extend]\nuseDefault = true\n\n' > "${merged}"
fi
awk '/^\[\[rules\]\]/{p=1} p' "${extra}" >> "${merged}"
echo "${merged}"
