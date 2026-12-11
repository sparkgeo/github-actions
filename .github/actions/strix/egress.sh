#!/usr/bin/env bash
# Egress allowlist for the Strix sandbox container (issue #188;
# docs/ai-security-agent-rule.md, rule 8). Strix keeps the agent in scope by
# prompt only, and its sandbox gets Docker's default bridge with open egress.
# This creates a Docker network NETWORK (Strix attaches the sandbox to it
# through STRIX_DOCKER_SANDBOX_NETWORK) whose containers may open connections
# only to the target host's IPv4 addresses and to the runner's DNS resolvers
# on port 53. Everything else they send through the runner is dropped in the
# DOCKER-USER chain, below the tool. Rules match the network's bridge
# interface, not the source address: the sandbox has NET_ADMIN and NET_RAW and
# could forge one. For a remote target, new connections from the sandbox to
# the runner itself (INPUT) are dropped too. Strix itself, and its model
# calls, run on the runner, outside the network.
#
# A target on localhost or a loopback address is reached on the runner itself (Strix
# rewrites it to host.docker.internal), so for one the runner stays reachable
# and only DNS is allowed out. The addresses are resolved once, here: a target
# behind a CDN whose addresses change during the run loses them, and other
# sites on the same CDN addresses stay reachable.
#
# Usage: egress.sh NETWORK TARGET_URL   create the network and the rules
#        egress.sh --remove NETWORK     remove them (reused or self-hosted runners)
set -euo pipefail
if [ "$1" = --remove ]; then
  NET="$2"
  # Containers first: a sandbox that outlived Strix (run-minutes, KILL) must not keep running without the rules.
  if docker network inspect "${NET}" > /dev/null 2>&1; then
    mapfile -t attached < <(docker network inspect "${NET}" --format '{{range .Containers}}{{.Name}}{{"\n"}}{{end}}' | sed '/^$/d')
    [ "${#attached[@]}" -eq 0 ] || docker rm -f "${attached[@]}" > /dev/null
    docker network rm "${NET}" > /dev/null || echo "::warning title=strix::could not remove the Docker network ${NET}"
  fi
  state="${RUNNER_TEMP:-/tmp}/strix-egress-${NET}.rules"
  if [ -f "${state}" ]; then
    while IFS= read -r rule; do
      # shellcheck disable=SC2086 # each rule is a list of iptables words
      sudo iptables -D ${rule} 2> /dev/null || true
    done < "${state}"
    rm -f "${state}"
  fi
  exit 0
fi
NET="$1"
TARGET="$2"
# The host, and whether it is the runner itself: "localhost" or a loopback address, not a name like 127.example.com.
read -r host loopback < <(python3 -I -c '
import ipaddress, sys, urllib.parse
h = urllib.parse.urlsplit(sys.argv[1]).hostname or ""
try:
    lo = ipaddress.ip_address(h).is_loopback
except ValueError:
    lo = h == "localhost"
print(h or "-", str(lo).lower())' "${TARGET}")
[ "${host}" != - ] || host=""
[ -n "${host}" ] || { echo "::error title=strix::no host in target-url ${TARGET}"; exit 1; }
sudo iptables -n -L DOCKER-USER > /dev/null 2>&1 \
  || { echo "::error title=strix::the runner's Docker has no DOCKER-USER iptables chain, so the sandbox's egress cannot be limited"; exit 1; }

# A bridge name of our own (at most 15 characters), so the rules can match the interface.
bridge="strix$(printf '%s' "${NET}" | sha256sum | cut -c1-10)"
docker network create --driver bridge -o "com.docker.network.bridge.name=${bridge}" "${NET}" > /dev/null

local_target="${loopback}"
allow=()
if [ "${local_target}" = false ]; then
  mapfile -t allow < <(getent ahostsv4 "${host}" | awk '{print $1}' | sort -u)
  [ "${#allow[@]}" -gt 0 ] || { echo "::error title=strix::cannot resolve ${host} on the runner"; exit 1; }
fi
# Docker's embedded DNS forwards to the host's upstream resolvers (not the systemd stub on 127.0.0.53).
conf=/etc/resolv.conf
[ -f /run/systemd/resolve/resolv.conf ] && conf=/run/systemd/resolve/resolv.conf
mapfile -t dns < <(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ && $2 !~ /^127\./ {print $2}' "${conf}" | sort -u)
# With only loopback resolvers on the host, Docker falls back to Google's public DNS.
[ "${#dns[@]}" -gt 0 ] || dns=(8.8.8.8 8.8.4.4)

rules=("DOCKER-USER -i ${bridge} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
for ip in "${allow[@]}"; do rules+=("DOCKER-USER -i ${bridge} -d ${ip} -j RETURN"); done
for ip in "${dns[@]}"; do
  rules+=("DOCKER-USER -i ${bridge} -d ${ip} -p udp --dport 53 -j RETURN" "DOCKER-USER -i ${bridge} -d ${ip} -p tcp --dport 53 -j RETURN")
done
rules+=("DOCKER-USER -i ${bridge} -j DROP")
if [ "${local_target}" = false ]; then
  rules+=("INPUT -i ${bridge} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "INPUT -i ${bridge} -j DROP")
fi
state="${RUNNER_TEMP:-/tmp}/strix-egress-${NET}.rules"
: > "${state}"
declare -A pos=([DOCKER-USER]=1 [INPUT]=1)
for rule in "${rules[@]}"; do
  chain="${rule%% *}"
  # shellcheck disable=SC2086 # each rule is a list of iptables words
  sudo iptables -I "${chain}" "${pos[${chain}]}" ${rule#* }
  pos[${chain}]=$((pos[${chain}] + 1))
  echo "${rule}" >> "${state}"
done
echo "sandbox network ${NET} (${bridge}): egress only to ${allow[*]:-the runner} and DNS ${dns[*]}"
