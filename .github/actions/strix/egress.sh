#!/usr/bin/env bash
# Egress allowlist for the Strix sandbox container (issue #188;
# docs/ai-security-agent-rule.md, rule 8). Strix keeps the agent in scope by
# prompt only, and its sandbox gets Docker's default bridge with open egress.
# This creates a Docker network NETWORK (Strix attaches the sandbox to it
# through STRIX_DOCKER_SANDBOX_NETWORK) whose containers may open connections
# only to the target host's IPv4 addresses and to the runner's DNS resolvers
# on port 53. Everything else they send through the runner is dropped in the
# DOCKER-USER chain, below the tool. Strix itself, and its model calls, run on
# the runner, outside the network.
#
# A target on localhost or 127.x is reached on the runner itself (Strix
# rewrites it to host.docker.internal), which this chain does not filter, so
# only DNS is allowed out. The addresses are resolved once, here: a target
# behind a CDN whose addresses change during the run loses them.
#
# Usage: egress.sh NETWORK TARGET_URL
set -euo pipefail
NET="$1"
TARGET="$2"
host="$(python3 -I -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or "")' "${TARGET}")"
[ -n "${host}" ] || { echo "::error title=strix::no host in target-url ${TARGET}"; exit 1; }
sudo iptables -n -L DOCKER-USER > /dev/null 2>&1 \
  || { echo "::error title=strix::the runner's Docker has no DOCKER-USER iptables chain, so the sandbox's egress cannot be limited"; exit 1; }

docker network create --driver bridge "${NET}" > /dev/null
subnet="$(docker network inspect "${NET}" --format '{{(index .IPAM.Config 0).Subnet}}')"

case "${host}" in
  localhost|127.*) allow=() ;;
  *)
    mapfile -t allow < <(getent ahostsv4 "${host}" | awk '{print $1}' | sort -u)
    [ "${#allow[@]}" -gt 0 ] || { echo "::error title=strix::cannot resolve ${host} on the runner"; exit 1; } ;;
esac
# Docker's embedded DNS forwards to the host's upstream resolvers (not the systemd stub on 127.0.0.53).
conf=/etc/resolv.conf
[ -f /run/systemd/resolve/resolv.conf ] && conf=/run/systemd/resolve/resolv.conf
mapfile -t dns < <(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ && $2 !~ /^127\./ {print $2}' "${conf}" | sort -u)
# With only loopback resolvers on the host, Docker falls back to Google's public DNS.
[ "${#dns[@]}" -gt 0 ] || dns=(8.8.8.8 8.8.4.4)

rules=(
  "-s ${subnet} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
)
for ip in "${allow[@]}"; do rules+=("-s ${subnet} -d ${ip} -j RETURN"); done
for ip in "${dns[@]}"; do rules+=("-s ${subnet} -d ${ip} -p udp --dport 53 -j RETURN" "-s ${subnet} -d ${ip} -p tcp --dport 53 -j RETURN"); done
rules+=("-s ${subnet} -j DROP")
pos=1
for rule in "${rules[@]}"; do
  # shellcheck disable=SC2086 # each rule is a list of iptables words
  sudo iptables -I DOCKER-USER "${pos}" ${rule}
  pos=$((pos + 1))
done
echo "sandbox network ${NET} (${subnet}): egress only to ${allow[*]:-the runner} and DNS ${dns[*]}"
