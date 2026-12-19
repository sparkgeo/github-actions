#!/usr/bin/env bash
# Checks the egress-filter action inside a running job (#306).
# Usage: probe.sh <audit|block> <field-cage log>; env IMAGE = a pulled image with wget.
set -euo pipefail

MODE="${1:?usage: probe.sh <audit|block> <log>}"
LOG="${2:?usage: probe.sh <audit|block> <log>}"
: "${IMAGE:?IMAGE must name a pulled image with wget}"

fail() { echo "::error title=egress-filter::$*"; exit 1; }
reach() { curl -sS --max-time 20 -o /dev/null "$1"; }
container() { docker run --rm "$@" "${IMAGE}" wget -q -T 20 -O /dev/null https://example.com; }

pgrep -x field-cage > /dev/null || fail "the field-cage agent is not running"
reach https://pypi.org/simple/six/ || fail "pypi.org is in allowed-endpoints but was not reachable"

case "${MODE}" in
  block)
    ! reach https://example.com || fail "example.com was reachable in block mode"
    ! reach https://1.1.1.1 || fail "1.1.1.1 (by IP) was reachable in block mode"
    ! container || fail "a container on the bridge network reached example.com in block mode"
    ! container --network host || fail "a container on the host network reached example.com in block mode"
    ;;
  audit)
    reach https://example.com || fail "example.com was not reachable in audit mode"
    container || fail "a container could not reach example.com in audit mode"
    grep -q 'verdict=DENY(not-in-policy) .* dst=example\.com ' "${LOG}" \
      || fail "the field-cage log has no would-be-refused line for example.com"
    ;;
  *) fail "mode must be audit or block" ;;
esac
echo "egress-filter ${MODE}: all probes passed"
