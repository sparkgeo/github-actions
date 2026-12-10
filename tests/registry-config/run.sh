#!/usr/bin/env bash
# Unit checks for registry-config/configure.sh in a throwaway HOME: no-op when
# empty, files written and read back by the real clients, existing settings
# kept, bad values rejected. The Docker step needs sudo and is covered by
# e2e.sh in CI. Needs bash, python3; npm, pip and go when present.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${HERE}/../../.github/actions/registry-config/configure.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
# CI sets REQUIRE_CLIENTS=1 so a missing npm, pip or go fails instead of skipping.
need() {
  if "$@" > /dev/null 2>&1; then return 0; fi
  [ -z "${REQUIRE_CLIENTS:-}" ] || fail "client missing: $*"
  return 1
}

run() {  # <home> [VAR=value ...]; sets rc, output in <home>/out
  local home="$1"; shift
  mkdir -p "${home}"
  : > "${home}/out"
  set +e
  env -u XDG_CONFIG_HOME HOME="${home}" GITHUB_OUTPUT="${home}/out" NPM_URL= PYPI_URL= GO_URL= DOCKER_MIRROR= HF_URL= \
    "$@" bash "${CONF}" > "${home}/log" 2>&1
  rc=$?
  set -e
}

echo "== all empty: no-op"
run "${TMP}/empty"
[ "${rc}" -eq 0 ] || fail "rc ${rc}"
[ -z "$(find "${TMP}/empty" -mindepth 1 -not -name out -not -name log)" ] || fail "files written: $(find "${TMP}/empty" -mindepth 1)"
grep -qx 'configured=' "${TMP}/empty/out" || fail "configured should be empty"

echo "== npm, pypi, go, hf set; existing settings kept"
H="${TMP}/set"
mkdir -p "${H}/.config/pip"
printf 'registry=https://registry.npmjs.org/\nsave-exact=true\n' > "${H}/.npmrc"
printf '[global]\ntimeout = 30\n' > "${H}/.config/pip/pip.conf"
run "${H}" NPM_URL=http://localhost:4873/ PYPI_URL=http://localhost:8080/simple/ \
  GO_URL=https://athens.example/ HF_URL=https://hf.example/
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${H}/log")"
grep -qx 'configured=npm,pypi,go,huggingface' "${H}/out" || fail "configured: $(cat "${H}/out")"
grep -qx 'hf-endpoint=https://hf.example/' "${H}/out" || fail "hf-endpoint"
[ "$(grep -c '^registry=' "${H}/.npmrc")" = 1 ] || fail "npmrc registry not replaced"
grep -qx 'registry=http://localhost:4873/' "${H}/.npmrc" || fail "npmrc registry"
grep -qx 'save-exact=true' "${H}/.npmrc" || fail "npmrc lost other settings"
grep -q '^timeout = 30' "${H}/.config/pip/pip.conf" || fail "pip.conf lost timeout"
grep -q '^index-url = http://localhost:8080/simple/' "${H}/.config/pip/pip.conf" || fail "pip index-url"
grep -q '^url = "http://localhost:8080/simple/"' "${H}/.config/uv/uv.toml" || fail "uv index"
grep -qx 'GOPROXY=https://athens.example/' "${H}/.config/go/env" || fail "GOPROXY"
! grep -q 'SUMDB' "${H}/.config/go/env" || fail "go env must leave GOSUMDB alone"

echo "== the clients read it back"
if need npm --version; then
  [ "$(env -u XDG_CONFIG_HOME HOME="${H}" npm config get registry)" = "http://localhost:4873/" ] || fail "npm reads $(env -u XDG_CONFIG_HOME HOME="${H}" npm config get registry)"
fi
if need python3 -m pip --version; then
  pipcfg="$(env -u XDG_CONFIG_HOME HOME="${H}" python3 -m pip config list 2>&1 || true)"
  grep -q "global.index-url='http://localhost:8080/simple/'" <<< "${pipcfg}" || fail "pip reads: ${pipcfg}"
fi
if need go version; then
  [ "$(env -u GOPROXY -u XDG_CONFIG_HOME HOME="${H}" go env GOPROXY)" = "https://athens.example/" ] || fail "go reads $(env -u GOPROXY -u XDG_CONFIG_HOME HOME="${H}" go env GOPROXY)"
fi

echo "== second run replaces, does not duplicate"
run "${H}" NPM_URL=https://proxy.example/npm/ GO_URL=https://proxy.example/go/
[ "$(grep -c '^registry=' "${H}/.npmrc")" = 1 ] || fail "npmrc registry duplicated"
grep -qx 'registry=https://proxy.example/npm/' "${H}/.npmrc" || fail "npmrc rerun"
[ "$(grep -c '^GOPROXY=' "${H}/.config/go/env")" = 1 ] || fail "go env rerun"

echo "== existing uv.toml kept; configured says pip"
H="${TMP}/uv"
mkdir -p "${H}/.config/uv"
printf '[[index]]\nurl = "https://team.example/simple/"\n' > "${H}/.config/uv/uv.toml"
cp "${H}/.config/uv/uv.toml" "${TMP}/uv.before"
run "${H}" PYPI_URL=https://proxy.example/simple/
run "${H}" PYPI_URL=https://proxy.example/simple/
[ "${rc}" -eq 0 ] || fail "rc ${rc}"
cmp -s "${TMP}/uv.before" "${H}/.config/uv/uv.toml" || fail "existing uv.toml changed"
grep -q '::warning.*uv.toml' "${H}/log" || fail "no uv.toml warning"
grep -qx 'configured=pip' "${H}/out" || fail "configured: $(cat "${H}/out")"
[ "$(grep -c '^index-url' "${H}/.config/pip/pip.conf")" = 1 ] || fail "pip index-url duplicated"

echo "== a uv.toml registry-config wrote is updated on the next run"
H="${TMP}/uvown"
run "${H}" PYPI_URL=https://a.example/simple/
run "${H}" PYPI_URL=https://b.example/simple/
grep -q '^url = "https://b.example/simple/"' "${H}/.config/uv/uv.toml" || fail "own uv.toml not updated: $(cat "${H}/.config/uv/uv.toml")"
grep -qx 'configured=pypi' "${H}/out" || fail "configured: $(cat "${H}/out")"

echo "== an invalid value later in the list leaves earlier clients untouched"
rm -rf "${TMP}/order"
run "${TMP}/order" NPM_URL=https://proxy.example/npm/ HF_URL=ftp://x/
[ "${rc}" -eq 1 ] || fail "rc ${rc}"
[ ! -e "${TMP}/order/.npmrc" ] || fail "npmrc written before HF_URL was rejected"

echo "== non-Linux runner fails with an error"
rm -rf "${TMP}/mac"
run "${TMP}/mac" RUNNER_OS=macOS NPM_URL=https://proxy.example/npm/
[ "${rc}" -eq 1 ] || fail "rc ${rc}"
grep -q '::error.*Linux' "${TMP}/mac/log" || fail "no Linux-only error"
run "${TMP}/mac" RUNNER_OS=macOS
[ "${rc}" -eq 0 ] || fail "all-empty on macOS should be a no-op"

echo "== a % in the URL is kept literally"
run "${TMP}/pct" PYPI_URL=https://proxy.example/simple%2Fpypi/
[ "${rc}" -eq 0 ] || fail "rc ${rc}: $(cat "${TMP}/pct/log")"
grep -q '^index-url = https://proxy.example/simple%2Fpypi/' "${TMP}/pct/.config/pip/pip.conf" || fail "pip index-url with %"

echo "== bad values rejected, for every input, before any file is written"
bads=(
  'ftp://x/'
  'https://a.example/ registry=https://evil.example/'
  "$(printf 'https://a.example/\nregistry=https://evil.example/')"
  'https://a.example/"x'
  'https://user:token@proxy.example/'
  'http://proxy.internal/simple/'
  'http://localhost.evil.example/'
  'http://localhost:1@evil.example/'
)
for var in NPM_URL PYPI_URL GO_URL DOCKER_MIRROR HF_URL; do
  for bad in "${bads[@]}"; do
    rm -rf "${TMP}/bad"
    run "${TMP}/bad" "${var}=${bad}"
    [ "${rc}" -eq 1 ] || fail "${var} accepted '${bad}'"
    grep -q '::error' "${TMP}/bad/log" || fail "${var} '${bad}': no ::error"
    [ -z "$(find "${TMP}/bad" -mindepth 1 -not -name out -not -name log)" ] || fail "${var} '${bad}': wrote files"
  done
done

echo "== https and http on localhost pass without a warning"
for ok in https://proxy.example/npm/ http://localhost:4873/ http://127.0.0.1/ http://localhost; do
  rm -rf "${TMP}/ok"
  run "${TMP}/ok" NPM_URL="${ok}"
  [ "${rc}" -eq 0 ] || fail "rejected '${ok}': $(cat "${TMP}/ok/log")"
  ! grep -q '::warning' "${TMP}/ok/log" || fail "warned for '${ok}'"
done

echo "== lint-precommit.yml passes only inputs action.yml declares"
ROOT="${HERE}/../.."
keys="$(awk '/registry-config$/{f=1; next} f && /with:/{w=1; next} w && /^ *[a-z-]+:/{sub(/^ */, ""); sub(/:.*/, ""); print; next} w{exit}' "${ROOT}/.github/workflows/lint-precommit.yml")"
[ "$(wc -w <<< "${keys}")" -ge 4 ] || fail "registry-config inputs not found in lint-precommit.yml: ${keys}"
for k in ${keys}; do
  grep -q "^  ${k}:" "${ROOT}/.github/actions/registry-config/action.yml" || fail "lint-precommit.yml passes unknown input ${k}"
done

echo "all registry-config checks passed"
