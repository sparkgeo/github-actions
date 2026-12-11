#!/usr/bin/env bash
# On a pull request the composite reads .gitleaks.toml and .gitleaksignore
# from the base commit (base-policy.sh), so a PR that adds a secret together
# with a config that drops the default rules, an all-path allowlist or an
# ignore entry still fails. Runs the composite's steps on a scratch repo.
# Needs gitleaks (GITLEAKS, default: on PATH), git.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="$(cd "${HERE}/../../.github/actions/gitleaks" && pwd)"
GITLEAKS="${GITLEAKS:-gitleaks}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# Mirrors the composite's Run Gitleaks step for a PR; sets rc.
scan_pr() {  # <repo> <base> <head>
  local policy="${TMP}/policy-$RANDOM" config args
  args=(--redact --no-banner --exit-code 1 --gitleaks-ignore-path "${policy}")
  config="$(cd "$1" && bash "${ACTION}/base-policy.sh" "$2" .gitleaks.toml "${policy}")"
  config="$(cd "$1" && bash "${ACTION}/config.sh" "${config}" "" "${policy}-merged.toml")"
  if [ -z "${config}" ]; then printf '[extend]\nuseDefault = true\n' > "${policy}/default.toml"; config="${policy}/default.toml"; fi
  set +e
  (cd "$1" && GIT_DIR="$(git rev-parse --absolute-git-dir)" "${GITLEAKS}" git "${policy}" --log-opts="$2..$3" --config "${config}" "${args[@]}") > "${TMP}/scan.log" 2>&1
  rc=$?
  set -e
}

repo() {  # <dir>: empty base commit; prints its SHA
  git init -q "$1"
  git -C "$1" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m base
  git -C "$1" rev-parse HEAD
}
commit() { git -C "$1" add -A; git -C "$1" -c user.name=t -c user.email=t@example.com commit -q -m "$2"; git -C "$1" rev-parse HEAD; }
# Assembled so no key-shaped value is committed; not the AWS docs example (allowlisted by default).
secret() { echo "aws = AKIA""Q2J7T4XB""ZRLM3NPZ" > "$1/creds.txt"; }

echo "== PR adds a secret and a config with no default rules and an all-path allowlist: still fails"
R="${TMP}/a"; BASE="$(repo "${R}")"; secret "${R}"
printf '[allowlist]\npaths = ['"'''"'.*'"'''"']\n' > "${R}/.gitleaks.toml"
HEAD="$(commit "${R}" pr)"
scan_pr "${R}" "${BASE}" "${HEAD}"
[ "${rc}" = 1 ] || { cat "${TMP}/scan.log"; fail "PR-head config bypassed the gate (rc ${rc})"; }

echo "== PR adds a secret and a .gitleaksignore entry for it: still fails"
R="${TMP}/b"; BASE="$(repo "${R}")"; secret "${R}"
HEAD="$(commit "${R}" pr)"
FP="$(cd "${R}" && "${GITLEAKS}" git . --log-opts="${BASE}..${HEAD}" --no-banner --exit-code 0 --report-format json --report-path - 2>/dev/null | sed -n 's/.*"Fingerprint": "\([^"]*\)".*/\1/p' | head -n1)"
[ -n "${FP}" ] || fail "no fingerprint for the test secret"
echo "${FP}" > "${R}/.gitleaksignore"
HEAD="$(commit "${R}" ignore)"
scan_pr "${R}" "${BASE}" "${HEAD}"
[ "${rc}" = 1 ] || { cat "${TMP}/scan.log"; fail "PR-head .gitleaksignore bypassed the gate (rc ${rc})"; }

echo "== base commit's own allowlist still applies"
R="${TMP}/c"; git init -q "${R}"
printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ['"'''"'creds\\.txt'"'''"']\n' > "${R}/.gitleaks.toml"
BASE="$(commit "${R}" base)"; secret "${R}"
HEAD="$(commit "${R}" pr)"
scan_pr "${R}" "${BASE}" "${HEAD}"
[ "${rc}" = 0 ] || { cat "${TMP}/scan.log"; fail "base allowlist not honoured (rc ${rc})"; }

echo "== malformed base SHA is refused"
if (cd "${R}" && bash "${ACTION}/base-policy.sh" "--output=x" .gitleaks.toml "${TMP}/bad") 2>/dev/null; then fail "base-policy.sh accepted a non-SHA base"; fi

echo "PASS"
