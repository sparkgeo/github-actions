#!/usr/bin/env bash
# Synthesise a CDK app on the PR head and base for the cost diff (issue #90).
# Usage: synth-pair.sh <head-checkout> <base-checkout> <working-dir> <node|python> <cdk-version> <synth-args> <plans-dir> <stacks-file> <usage-file>
# Lays templates out as <plans-dir>/{head,base}/<stack>/plan.json, writes the
# union of stack names to <stacks-file>, and prints key=value lines for
# GITHUB_OUTPUT:
#   head=true|false   false: no CDK app (or no stack) on the head; nothing to price
#   base=true|false   false: no CDK app at <working-dir> on the base (a new app)
#   note=<text>       set when head=false, for the PR comment
#   base-usage=<path> the usage file as seen from the base checkout
# A synth failure on either side exits non-zero (synth.sh prints the log).
set -euo pipefail
HEAD="$1"; BASE="$2"; WORKDIR="$3"; RUNTIME="$4"; CDK_VERSION="$5"; SYNTH_ARGS="$6"; PLANS="$7"; STACKS="$8"; USAGE="${9:-}"
SYNTH="$(dirname "${BASH_SOURCE[0]}")/synth.sh"

case "${USAGE}" in
  '') echo "base-usage=" ;;
  /*) echo "base-usage=${USAGE}" ;;
  *) echo "base-usage=${BASE}/${USAGE}" ;;
esac
: > "${STACKS}.all"
if [ ! -f "${HEAD}/${WORKDIR}/cdk.json" ]; then
  echo "::notice title=infracost::no CDK app at ${WORKDIR} on the head ref (removed or moved); nothing to price" >&2
  echo "head=false"
  echo "note=No CDK app at ${WORKDIR} on this pull request; nothing to price"
  exit 0
fi
bash "${SYNTH}" "${HEAD}" "${WORKDIR}" "${RUNTIME}" "${CDK_VERSION}" "${SYNTH_ARGS}" "${PLANS}/head" "${STACKS}.all" >&2
if [ ! -s "${STACKS}.all" ]; then
  echo "::notice title=infracost::the CDK app at ${WORKDIR} synthesised no stacks on the head ref; nothing to price" >&2
  echo "head=false"
  echo "note=The CDK app at ${WORKDIR} has no stacks on this pull request; nothing to price"
  exit 0
fi
echo "head=true"
if [ -f "${BASE}/${WORKDIR}/cdk.json" ]; then
  bash "${SYNTH}" "${BASE}" "${WORKDIR}" "${RUNTIME}" "${CDK_VERSION}" "${SYNTH_ARGS}" "${PLANS}/base" "${STACKS}.all" >&2
  echo "base=true"
else
  echo "::notice title=infracost::no CDK app at ${WORKDIR} on the base ref; pricing the head alone, without a gate" >&2
  echo "base=false"
fi
# A stack added or removed on one side is skipped there by mkconfig.sh.
sort -u "${STACKS}.all" > "${STACKS}"
