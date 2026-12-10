#!/usr/bin/env bash
# Points package clients at the org proxy registry (issue #231). Inputs via
# env: NPM_URL, PYPI_URL, GO_URL, DOCKER_MIRROR, HF_URL; each empty = leave
# that client alone. Writes user-level config files rather than GITHUB_ENV, so
# every later step and tool (pre-commit hook envs, npm ci, go build) reads
# them. Writes `configured` and `hf-endpoint` to GITHUB_OUTPUT.
set -euo pipefail

CONFIG="${XDG_CONFIG_HOME:-${HOME}/.config}"
configured=()

check_url() {  # <name> <value>: one http(s) URL, no whitespace or quotes (values land in INI, TOML and JSON files)
  if [[ ! "$2" =~ ^https?://[^[:space:][:cntrl:]\"\'\\]+$ ]]; then
    echo "::error title=registry-config::$1 must be a single http(s) URL, got '$2'"
    exit 1
  fi
  local host="${2#*://}"
  host="${host%%/*}"
  # Org variables are not secrets: a user:token@ would be logged and written in clear.
  if [[ "${host}" == *@* ]]; then
    echo "::error title=registry-config::$1 must not carry credentials (user@host)"
    exit 1
  fi
  # Plain http lets anyone on the path swap a package: only the runner itself.
  if [[ "$2" == http://* && ! "${host}" =~ ^(localhost|127\.0\.0\.1)(:[0-9]+)?$ ]]; then
    echo "::error title=registry-config::$1 must be https (plain http is only accepted for localhost)"
    exit 1
  fi
}

# Check every value before writing anything, so a bad one leaves no partial config.
any=""
for pair in npm-url:NPM_URL pypi-url:PYPI_URL go-url:GO_URL docker-mirror:DOCKER_MIRROR hf-url:HF_URL; do
  var="${pair#*:}"
  value="${!var:-}"
  if [ -n "${value}" ]; then check_url "${pair%%:*}" "${value}"; any=1; fi
done
# The config paths and GNU sed below are Linux ones (go reads ~/Library on macOS).
if [ -n "${any}" ] && [ "${RUNNER_OS:-Linux}" != Linux ]; then
  echo "::error title=registry-config::registry-config supports Linux runners only (RUNNER_OS=${RUNNER_OS})"
  exit 1
fi

set_line() {  # <file> <key> <line>: replace any existing "<key>=" line
  mkdir -p "$(dirname "$1")"
  touch "$1"
  sed -i "/^$2=/d" "$1"
  echo "$3" >> "$1"
}

if [ -n "${NPM_URL:-}" ]; then
  # npm's default replace-registry-host=npmjs rewrites registry.npmjs.org
  # URLs in package-lock.json to this registry, so `npm ci` follows it too.
  set_line "${HOME}/.npmrc" registry "registry=${NPM_URL}"
  configured+=(npm)
fi

if [ -n "${PYPI_URL:-}" ]; then
  mkdir -p "${CONFIG}/pip" "${CONFIG}/uv"
  python3 -I - "${CONFIG}/pip/pip.conf" "${PYPI_URL}" <<'PY'
import configparser, sys
c = configparser.ConfigParser(interpolation=None)  # a % in the URL is literal
c.read(sys.argv[1])
c.setdefault("global", {})
c["global"]["index-url"] = sys.argv[2]
with open(sys.argv[1], "w") as f:
    c.write(f)
PY
  marker="# written by registry-config (#231)"
  if [ -s "${CONFIG}/uv/uv.toml" ] && [ "$(head -n1 "${CONFIG}/uv/uv.toml")" != "${marker}" ]; then
    # pip only: the output says so, so a caller can tell uv was left alone.
    echo "::warning title=registry-config::${CONFIG}/uv/uv.toml exists; not changed, uv does not use the proxy (set the index there)"
    configured+=(pip)
  else
    printf '%s\n[[index]]\nurl = "%s"\ndefault = true\n' "${marker}" "${PYPI_URL}" > "${CONFIG}/uv/uv.toml"
    configured+=(pypi)
  fi
fi

if [ -n "${GO_URL:-}" ]; then
  # No ",direct" fallback: a module the proxy lacks fails instead of going
  # around it. GOSUMDB stays on: go asks the proxy's /sumdb/ endpoint and
  # connects to sum.golang.org directly only when the proxy does not serve
  # it, so block that host in egress to keep checksums on the proxy too.
  set_line "${CONFIG}/go/env" GOPROXY "GOPROXY=${GO_URL}"
  configured+=(go)
fi

if [ -n "${DOCKER_MIRROR:-}" ]; then
  # Docker Hub pulls only; images named with another registry are not mirrored.
  # Best effort: dockerd falls back to Docker Hub when the mirror fails, so
  # block the Docker Hub hosts in egress if the mirror must be the only path.
  daemon=/etc/docker/daemon.json
  # A restart stops every running container (job `services:` included), and
  # needs sudo and systemd: skip with a warning rather than break the job.
  if ! sudo -n true 2>/dev/null || ! command -v systemctl > /dev/null; then
    echo "::warning title=registry-config::docker-mirror needs sudo and systemd to restart dockerd; Docker Hub pulls are not mirrored"
  elif [ -n "$(docker ps -q 2>/dev/null)" ]; then
    echo "::warning title=registry-config::containers are running (job services?); not restarting dockerd, Docker Hub pulls are not mirrored. Run registry-config before they start"
  else
    current="$(sudo cat "${daemon}" 2>/dev/null || true)"
    [ -n "${current//[[:space:]]/}" ] || current='{}'
    # Build the new file first: invalid JSON fails here, before the file is touched.
    new="$(jq --arg m "${DOCKER_MIRROR}" '."registry-mirrors" = ([$m] + ((."registry-mirrors" // []) - [$m]))' <<< "${current}")"
    backup="$(mktemp)"
    had_file=""
    if sudo test -f "${daemon}"; then sudo cp "${daemon}" "${backup}"; had_file=1; fi
    printf '%s\n' "${new}" | sudo tee "${daemon}" > /dev/null
    if ! sudo systemctl restart docker; then
      # Put the old file back so Docker comes up again for the rest of the job.
      if [ -n "${had_file}" ]; then sudo cp "${backup}" "${daemon}"; else sudo rm -f "${daemon}"; fi
      sudo systemctl restart docker || true
      echo "::error title=registry-config::dockerd did not start with registry-mirrors ${DOCKER_MIRROR}; daemon.json restored"
      exit 1
    fi
    rm -f "${backup}"
    configured+=(docker)
  fi
fi

if [ -n "${HF_URL:-}" ]; then
  configured+=(huggingface)
fi

list="$(IFS=,; echo "${configured[*]}")"
{
  echo "configured=${list}"
  echo "hf-endpoint=${HF_URL:-}"
} >> "${GITHUB_OUTPUT:-/dev/null}"
if [ -z "${list}" ]; then
  echo "registry-config: no proxy variables set; clients use their public registries"
else
  echo "registry-config: proxy configured for ${list}"
fi
