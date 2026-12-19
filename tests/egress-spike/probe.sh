#!/usr/bin/env bash
# Spike for #306: probes an egress filter on a Blacksmith runner.
# Throwaway: this file and egress-spike.yml are not merged.
#
# Usage: probe.sh <audit|block>; env TOOL, RUNNER_LABEL.
# Writes a table to the job summary. In block mode it fails when an allowed
# host is unreachable or a host off the list is reachable. Docker container
# results are recorded, not asserted: the spike is there to find out.
set -uo pipefail

MODE="${1:?usage: probe.sh <audit|block>}"
case "${MODE}" in audit|block) ;; *) echo "::error::mode must be audit or block"; exit 2 ;; esac

row() { echo "| $1 | $2 |" >> "${GITHUB_STEP_SUMMARY}"; echo "$1: $2"; }
# probe <label> <cmd...>: runs cmd with a time limit, records reachable or failed.
probe() {
  local label="$1"; shift
  if timeout 90 "$@" > "${RUNNER_TEMP}/probe.out" 2>&1; then
    row "${label}" reachable; return 0
  fi
  row "${label}" "failed: $(tail -n 1 "${RUNNER_TEMP}/probe.out" | tr '|' '/')"; return 1
}

{
  echo "### ${TOOL} ${MODE} on ${RUNNER_LABEL}"
  echo
  echo "| probe | result |"
  echo "|---|---|"
} >> "${GITHUB_STEP_SUMMARY}"

bad=0
must_reach() { probe "$@" || { [ "${MODE}" = audit ] || bad=1; }; }
must_fail() { if probe "$@"; then [ "${MODE}" = audit ] || bad=1; fi; }

must_reach "curl pypi.org (allowed)" curl -sS --max-time 20 -o /dev/null https://pypi.org/simple/six/
must_reach "pip download six (allowed)" python3 -m pip download --no-deps -q -d "${RUNNER_TEMP}/pip" six
must_reach "docker pull alpine (allowed)" docker pull -q alpine:3.20
must_fail "curl example.com (not allowed)" curl -sS --max-time 20 -o /dev/null https://example.com
must_fail "curl 1.1.1.1 by IP (not allowed)" curl -sS --max-time 20 -o /dev/null https://1.1.1.1

# Recorded only: whether each tool sees traffic from containers and apt.
probe "apt-get update (mirrors not listed)" sudo apt-get update -q || true
probe "container on bridge network: example.com" docker run --rm alpine:3.20 wget -q -T 20 -O /dev/null https://example.com || true
probe "container on host network: example.com" docker run --rm --network host alpine:3.20 wget -q -T 20 -O /dev/null https://example.com || true

if [ "${bad}" -ne 0 ]; then
  echo "::error title=egress-spike::${TOOL} ${MODE}: an allowed host failed or a host off the list was reachable (see the summary)"
  exit 1
fi
