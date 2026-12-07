#!/usr/bin/env bash
# Plans every listed stack of one checkout and writes plan JSON per stack
# (issue #89). Usage: plan.sh <checkout-root> <stacks.txt> <plans-dir>
# For each stack: tofu init, tofu plan -lock=false, tofu show -json. A stack
# missing from the checkout (new on the head ref, or deleted by the PR when
# ROOT is the head) is skipped with a notice. Stacks must plan without -var
# flags (a caller's env does not reach a reusable workflow): set inputs with
# Terramate globals or committed terraform.tfvars / *.auto.tfvars files.
set -euo pipefail

ROOT="${1:?checkout root}"; STACKS="${2:?stack list}"; PLANS="${3:?plans dir}"
TOFU="${TOFU:-tofu}"
# One provider download for every stack and both refs.
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-${RUNNER_TEMP:-/tmp}/tofu-plugin-cache}"
mkdir -p "${TF_PLUGIN_CACHE_DIR}"
# The binary plan can hold sensitive values; remove it even when a step fails.
bin=""
trap '[ -z "${bin}" ] || rm -f "${bin}"' EXIT
while IFS= read -r stack; do
  [ -n "${stack}" ] || continue
  case "/${stack}/" in
    */../*|//*) echo "::error title=infracost::stack path must be relative with no '..': ${stack}"; exit 2 ;;
  esac
  dir="${ROOT}/${stack}"
  if [ ! -d "${dir}" ]; then
    echo "::notice title=infracost::${stack} does not exist in ${ROOT}; not planned there"
    continue
  fi
  echo "::group::plan ${stack}"
  out="${PLANS:?}/${stack:?}"
  mkdir -p "${out}"
  bin="${out}/plan.bin"
  ( cd "${dir}" \
    && "${TOFU}" init -input=false -no-color > /dev/null \
    && "${TOFU}" plan -input=false -lock=false -no-color -out="${bin}" > /dev/null \
    && "${TOFU}" show -json "${bin}" > "${out}/plan.json" )
  rm -f "${bin}"
  echo "::endgroup::"
done < "${STACKS}"
