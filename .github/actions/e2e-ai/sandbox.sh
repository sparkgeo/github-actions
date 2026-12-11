#!/usr/bin/env bash
# Runs a command as a separate Linux user whose outbound traffic is
# allowlisted in iptables below the tool (security-agent rule 8):
#
#   sandbox.sh setup  USER TARGET_URL MODEL_URL [HOST...]
#                                                create USER; allow 127.0.0.0/8 and ::1, the addresses of the
#                                                target's host, the model's host and each HOST, and DNS;
#                                                reject everything else USER sends
#   sandbox.sh run    USER ENV_FILE DIR CMD...   run CMD in DIR as USER with only the variables in ENV_FILE
#   sandbox.sh remove USER                       stop USER's processes, delete the rules and the user
#
# The rules match the socket owner's uid (-m owner), so they cover every
# process USER starts: the test runner holding the key, the browser, and
# anything the page makes the browser fetch. USER has no sudo, no docker
# group and no access to the runner's token or workspace.
#
# Limits: IPv4 only (IPv6 is rejected except ::1); addresses are resolved
# once, at setup; DNS to the allowed resolvers stays open and can carry data
# out; 127.0.0.0/8 stays open (a target or a mock model on 127.0.0.1 needs
# it), so services that listen on the runner's loopback are reachable. The
# runner's other addresses are not, though the kernel routes them over lo.
set -euo pipefail

state() { echo "${RUNNER_TEMP:-/tmp}/e2e-ai-egress-$1.rules"; }

drop_rules() {  # delete the rules recorded for USER $1
  local file tool rule spec
  file="$(state "$1")"
  [ -f "${file}" ] || return 0
  while read -r tool rule; do
    read -ra spec <<< "${rule}"
    sudo "${tool}" -D OUTPUT "${spec[@]}" 2> /dev/null || true
  done < "${file}"
  rm -f "${file}"
}

host_of() { python3 -I -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or "")' "$1"; }

is_loopback() {
  python3 -I -c '
import ipaddress, sys
h = sys.argv[1]
try:
    sys.exit(0 if ipaddress.ip_address(h).is_loopback else 1)
except ValueError:
    sys.exit(0 if h == "localhost" else 1)' "$1"
}

case "${1:-}" in
  setup)
    [ "$#" -ge 4 ] || { echo "usage: sandbox.sh setup USER TARGET_URL MODEL_URL [HOST...]" >&2; exit 2; }
    user="$2"; target="$3"; model="$4"; shift 4
    [[ "${user}" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "::error title=e2e-ai::bad sandbox user name '${user}'"; exit 2; }
    id "${user}" > /dev/null 2>&1 || sudo useradd --create-home --user-group --shell /bin/bash "${user}"
    uid="$(id -u "${user}")"

    allow=()
    hosts=()
    for url in "${target}" "${model}"; do
      [ -n "${url}" ] || continue
      host="$(host_of "${url}")"
      [ -n "${host}" ] || { echo "::error title=e2e-ai::no host in '${url}'"; exit 1; }
      hosts+=("${host}")
    done
    for host in "$@"; do
      [[ "${host}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || { echo "::error title=e2e-ai::bad host name in allowed-hosts: '${host}'"; exit 1; }
      hosts+=("${host}")
    done
    for host in "${hosts[@]}"; do
      is_loopback "${host}" && continue
      mapfile -t ips < <(getent ahostsv4 "${host}" | awk '{print $1}' | sort -u)
      [ "${#ips[@]}" -gt 0 ] || { echo "::error title=e2e-ai::cannot resolve ${host} on the runner"; exit 1; }
      allow+=("${ips[@]}")
    done
    # The runner's resolvers: systemd-resolved's stub is on loopback; its upstreams come from resolv.conf.
    mapfile -t dns < <({ awk '/^nameserver/ {print $2}' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null || true; } \
      | grep -E '^[0-9.]+$' | grep -v '^127\.' | sort -u)

    drop_rules "${user}"  # a reused runner: rules from an earlier setup go first
    file="$(state "${user}")"; : > "${file}"
    n=1
    add() {  # add TOOL RULE...: insert at the next position in OUTPUT and record it for remove
      local tool="$1"; shift
      sudo "${tool}" -I OUTPUT "${n}" -m owner --uid-owner "${uid}" "$@"
      printf '%s -m owner --uid-owner %s %s\n' "${tool}" "${uid}" "$*" >> "${file}"
      n=$((n + 1))
    }
    # -d: the runner's own addresses also go over lo, and they must not be open.
    add iptables -o lo -d 127.0.0.0/8 -j ACCEPT
    add iptables -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    for ip in "${allow[@]}"; do add iptables -d "${ip}" -p tcp -j ACCEPT; done
    for ip in "${dns[@]}"; do
      add iptables -d "${ip}" -p udp --dport 53 -j ACCEPT
      add iptables -d "${ip}" -p tcp --dport 53 -j ACCEPT
    done
    add iptables -p tcp -j REJECT --reject-with tcp-reset
    add iptables -j REJECT
    n=1
    add ip6tables -o lo -d ::1/128 -j ACCEPT
    add ip6tables -j REJECT
    echo "sandbox user ${user} (uid ${uid}): loopback, ${#allow[@]} address(es) of ${hosts[*]:-no remote host}, ${#dns[@]} resolver(s)"
    ;;

  run)
    [ "$#" -ge 5 ] || { echo "usage: sandbox.sh run USER ENV_FILE DIR CMD..." >&2; exit 2; }
    user="$2"; env_file="$3"; dir="$4"; shift 4
    # sudo resets the environment: the command sees only what ENV_FILE exports. Values never go on a command line.
    sudo -u "${user}" -H bash -c 'set -a; . "$1"; set +a; cd "$2"; shift 2; exec "$@"' _ "${env_file}" "${dir}" "$@"
    ;;

  remove)
    [ "$#" -eq 2 ] || { echo "usage: sandbox.sh remove USER" >&2; exit 2; }
    user="$2"
    if id "${user}" > /dev/null 2>&1; then
      # Processes first: a browser that outlived the tests must not run without the rules.
      # Until none is left: a process can fork while pkill runs, and userdel refuses a user with processes.
      for _ in $(seq 10); do
        sudo pkill -KILL -u "${user}" || break
        sleep 0.5
      done
      sudo userdel --remove "${user}" 2> /dev/null || echo "::warning title=e2e-ai::could not delete the sandbox user ${user}"
    fi
    drop_rules "${user}"
    ;;

  *)
    echo "usage: sandbox.sh setup|run|remove ..." >&2; exit 2 ;;
esac
