#!/usr/bin/env bash
# Lockfile listing (issue #229), offline: packages.py on the lockfile fixtures.
#   - yarn aliases resolve to the real package; workspace, git and local
#     entries are skipped; private-index and tarball entries are listed with
#     their origin in private.json and kept out of the verify inputs, never
#     looked up on the public registry
#   - requirements -r/-c includes are followed (cycles once); an include
#     outside the repository, as a URL or missing fails the listing
#   - a go.mod replace lists the module really built; a local replace is skipped
#   - a requirement with no exact pin is reported, not silently dropped
#   - a second version of one PyPI name goes in its own verify input
#   - with a base commit only added or changed pins are listed
# Usage: tests/guarddog/packages.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIST="${HERE}/../../.github/actions/guarddog/packages.py"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
cp -R "${HERE}/fixtures/lockfiles" "${WORK}/repo"
# Stored as *.fixture so the repo's own dependency scanners do not read them.
find "${WORK}/repo" -name '*.fixture' -exec sh -c 'mv "$1" "${1%.fixture}"' _ {} \;
git -C "${WORK}/repo" init -q
git -C "${WORK}/repo" add -A
git -C "${WORK}/repo" -c user.name=t -c user.email=t@example.com commit -qm base

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
list() { rm -rf "${WORK}/out"; python3 -I "${LIST}" --root "${WORK}/repo" --out "${WORK}/out" "$@" 2>"${WORK}/stderr"; }
keys() { python3 -I -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1])))))' "${WORK}/out/sources.json"; }
private() { python3 -I -c 'import json,sys; print(" ".join(f"{k}={v}" for k, v in sorted(json.load(open(sys.argv[1])).items())))' "${WORK}/out/private.json"; }

out="$(list)"
check "registry pins listed, alias resolved to the real package" "$(keys)" \
  "go:github.com/example/errors-fork@v0.0.1 npm:fixture-real-name@2.0.1 npm:left-pad@1.3.0 npm:ms@2.1.3 npm:tarball@1.0.0 pypi:internal-lib@1.0.0 pypi:requests@2.32.5 pypi:six@1.16.0 pypi:six@1.17.0"
check "workspace, git and local replace entries skipped" "$(printf '%s\n' "${out}" | grep '^skipped=')" "skipped=3"
check "private-index and tarball entries carry their origin" "$(private)" \
  "npm:tarball@1.0.0=https://example.com/tarball-1.0.0.tgz pypi:internal-lib@1.0.0=https://pypi.internal.example/simple"
check "private entries are not in the verify inputs" "$(cat "${WORK}/out/requirements.txt" "${WORK}/out/package.json" | grep -c 'internal-lib\|tarball')" "0"
check "unpinned requirement reported" "$(grep -c 'pin no exact version.*flask>=3' "${WORK}/stderr")" "1"
check "second PyPI version in its own input" "$(cat "${WORK}/out/requirements.txt" "${WORK}/out/pypi-1/requirements.txt" | tr '\n' ' ')" \
  "requests==2.32.5 six==1.16.0 six==1.17.0 "

BASE="$(git -C "${WORK}/repo" rev-parse HEAD)"
sed -i 's/six==1.16.0/six==1.17.0/' "${WORK}/repo/requirements.txt"
printf 'flask==3.1.1\n' > "${WORK}/repo/requirements-new.txt"
git -C "${WORK}/repo" add -A
list --base "${BASE}" > /dev/null
check "base diff lists only the bump and the new lockfile" "$(keys)" "pypi:flask@3.1.1 pypi:six@1.17.0"

git -C "${WORK}/repo" -c user.name=t -c user.email=t@example.com commit -qm head
printf '{"lockfileVersion": 1, "dependencies": {"ms": {"version": "2.1.3", "dependencies": {"debug": {"version": "4.4.1"}}}}}' > "${WORK}/repo/package-lock.json"
printf 'lockfileVersion: 5.4\n\npackages:\n\n  /ms/2.1.3:\n    resolution: {integrity: sha512-x}\n' > "${WORK}/repo/pnpm-lock.yaml"
git -C "${WORK}/repo" add -A
list > /dev/null
check "package-lock v1 nested dependencies read" "$(keys | tr ' ' '\n' | grep -c '^npm:\(ms@2.1.3\|debug@4.4.1\)$')" "2"
check "a lockfile that yields no pins is reported" "$(grep -c 'no pinned packages read from pnpm-lock.yaml' "${WORK}/stderr")" "1"

status=0; python3 -I "${LIST}" --root "${WORK}" --out "${WORK}/out" > /dev/null 2>&1 || status=$?
check "outside a git repository the listing fails" "${status}" "1"

# Requirements includes and index provenance, in a fresh repository.
REPO="${WORK}/inc"; mkdir -p "${REPO}/deps"; git -C "${REPO}" init -q
printf -- '-r deps/base.in\n-c deps/pins.in\n' > "${REPO}/requirements.txt"
printf 'idna==3.10\n-r ../requirements.txt\n' > "${REPO}/deps/base.in"
printf 'certifi==2025.8.3\n' > "${REPO}/deps/pins.in"
git -C "${REPO}" add -A
inc() { rm -rf "${WORK}/out"; python3 -I "${LIST}" --root "${REPO}" --out "${WORK}/out" 2>"${WORK}/stderr"; }
inc > /dev/null
check "-r/-c includes followed, cycle read once, source kept" \
  "$(python3 -I -c 'import json,sys; print(" ".join(f"{k}={v}" for k, v in sorted(json.load(open(sys.argv[1])).items())))' "${WORK}/out/sources.json")" \
  "pypi:certifi@2025.8.3=deps/pins.in pypi:idna@3.10=deps/base.in"
printf -- '--extra-index-url https://pkgs.internal.example/simple\n' >> "${REPO}/deps/pins.in"
inc > /dev/null
check "a private index in an include marks every pin private" "$(private)" \
  "pypi:certifi@2025.8.3=--extra-index-url https://pkgs.internal.example/simple pypi:idna@3.10=--extra-index-url https://pkgs.internal.example/simple"
check "private pins are not verified on PyPI" "$(test -e "${WORK}/out/requirements.txt" && echo written || echo none)" "none"
# shellcheck disable=SC2016 # a literal ${HOME} in an include
for bad in '-r ../../etc/passwd' '-r https://example.com/r.txt' '--requirement=${HOME}/r.txt' '-c deps/missing.txt'; do
  printf -- '%s\n' "${bad}" > "${REPO}/requirements.txt"
  status=0; inc > /dev/null || status=$?
  check "include ${bad} fails the listing" "${status}" "1"
done
ln -s /etc "${REPO}/deps/etc"; printf -- '-r deps/etc/hostname\n' > "${REPO}/requirements.txt"
status=0; inc > /dev/null || status=$?
check "a symlinked include leaving the repository fails the listing" "${status}" "1"

printf 'ms@^2:\n  version "2.1.3"\n  resolved "https://npm.internal.example/ms/-/ms-2.1.3.tgz#abc"\n' > "${REPO}/yarn.lock"
printf 'lockfileVersion: 9.0\n\npackages:\n\n  debug@4.4.1:\n    resolution: {integrity: sha512-x, tarball: https://npm.internal.example/debug-4.4.1.tgz}\n' > "${REPO}/pnpm-lock.yaml"
rm "${REPO}/requirements.txt"; git -C "${REPO}" add -A
inc > /dev/null
check "yarn resolved and pnpm tarball URLs kept as origin" "$(private)" \
  "npm:debug@4.4.1=https://npm.internal.example/debug-4.4.1.tgz npm:ms@2.1.3=https://npm.internal.example/ms/-/ms-2.1.3.tgz"

exit "${fail}"
