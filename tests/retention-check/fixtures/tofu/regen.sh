#!/usr/bin/env bash
# Regenerates plan-<name>.json from src/<name>/*.tf with OpenTofu. Offline:
# dummy credentials, every skip_* flag set, nothing is applied. Needs tofu and
# network access to the provider registry.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for dir in "${HERE}"/src/*/; do
  name="$(basename "${dir}")"
  work="$(mktemp -d)"
  cp -R "${dir}." "${work}/"
  (cd "${work}" && tofu init -input=false > /dev/null && tofu plan -input=false -out p.out > /dev/null && tofu show -json p.out) | jq . > "${HERE}/plan-${name}.json"
  rm -rf "${work:?}"
  echo "plan-${name}.json"
done
