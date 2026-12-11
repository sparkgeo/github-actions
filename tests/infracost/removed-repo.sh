#!/usr/bin/env bash
# Builds a two-commit Terramate repo for the deleted-stack check (#287):
# the base commit has stacks keep (t3.micro) and gone (m5.large); the head
# commit deletes gone and moves keep to t3.small. Prints the base SHA.
# Usage: removed-repo.sh <dir>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMPL="${HERE}/fixtures/removed/main.tf.tmpl"
DIR="${1:?repo dir}"
mkdir -p "${DIR}"
git -C "${DIR}" init -q -b main
git -C "${DIR}" config user.email ci@example.invalid
git -C "${DIR}" config user.name ci
stack() {  # <name> <instance type>
  mkdir -p "${DIR}/$1"
  sed "s/INSTANCE_TYPE/$2/" "${TMPL}" > "${DIR}/$1/main.tf"
  printf 'stack {\n  name = "%s"\n}\n' "$1" > "${DIR}/$1/stack.tm.hcl"
}
stack keep t3.micro
stack gone m5.large
git -C "${DIR}" add -A && git -C "${DIR}" commit -q -m base
base="$(git -C "${DIR}" rev-parse HEAD)"
git -C "${DIR}" rm -q -r gone
stack keep t3.small
git -C "${DIR}" add -A && git -C "${DIR}" commit -q -m head
echo "${base}"
