#!/usr/bin/env bash
# Malicious-package check (issue #229): scan the fixture packages with GuardDog
# and run gate.py on the results.
#   - the PyPI install hook and the npm postinstall downloader are high_risk
#   - with fail-on-severity high both block; with the allowlist only the PyPI one does,
#     and the npm one is a suppressed SARIF result
#   - an allowlist entry without a reviewer or with a bad date is rejected
#   - allowlisting only some of a package's rules, or another version, clears nothing
#   - a package GuardDog could not analyse blocks unless allowlisted as `unanalysed`
#   - fail-on-severity medium blocks a suspicious package, fail-on-severity high does not
# Usage: tests/guarddog/run.sh <guarddog venv bin dir>
set -euo pipefail
BIN="${1:?usage: run.sh <venv bin dir>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${HERE}/../../.github/actions/guarddog"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
mkdir -p "${WORK}/results"

wrap() {  # verify-shaped list from a single `scan` result
  "${BIN}/python" -I -c 'import json,sys; r=json.load(open(sys.argv[1])); json.dump([{"dependency": sys.argv[2], "version": sys.argv[3], "result": r}], open(sys.argv[4], "w"))' "$@"
}
"${BIN}/guarddog" pypi scan "${HERE}/fixtures/pypi-install-hook" --output-format json > "${WORK}/p.json"
wrap "${WORK}/p.json" fixture-install-hook 0.0.1 "${WORK}/results/pypi.json"
"${BIN}/guarddog" npm scan "${HERE}/fixtures/npm-postinstall" --output-format json > "${WORK}/n.json"
wrap "${WORK}/n.json" fixture-postinstall 0.0.1 "${WORK}/results/npm-0.json"
printf '{"pypi:fixture-install-hook@0.0.1": "tests/guarddog/fixtures/pypi-install-hook/setup.py", "npm:fixture-postinstall@0.0.1": "tests/guarddog/fixtures/npm-postinstall/package.json"}' > "${WORK}/sources.json"

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
RESULTS="${WORK}/results"
gate() { "${BIN}/python" -I "${ACTION}/gate.py" --results "${RESULTS}" --sources "${WORK}/sources.json" --sarif "${WORK}/out.sarif" "$@" 2>"${WORK}/stderr"; }
count() { grep -o "^$1-count=[0-9]*" "${WORK}/out" | cut -d= -f2; }

status=0; gate --fail-on-severity high > "${WORK}/out" || status=$?
check "both fixtures block at fail-on-severity high" "$(count blocking)/${status}" "2/1"

status=0; gate --fail-on-severity high --allowlist "${HERE}/fixtures/allowlist.yml" > "${WORK}/out" || status=$?
check "allowlisted npm fixture no longer blocks" "$(count blocking)/$(count flagged)/${status}" "1/2/1"
check "allowlisted findings are suppressed in SARIF" \
  "$("${BIN}/python" -I -c 'import json,sys; print(sum(1 for r in json.load(open(sys.argv[1]))["runs"][0]["results"] if r.get("suppressions")))' "${WORK}/out.sarif")" "2"

status=0; gate --fail-on-severity none > "${WORK}/out" || status=$?
check "fail-on-severity none reports only" "$(count blocking)/${status}" "0/0"

printf 'exceptions:\n  - package: x@1\n    rule: typosquatting\n    date: 2026-10-15\n' > "${WORK}/bad.yml"
status=0; gate --fail-on-severity high --allowlist "${WORK}/bad.yml" > "${WORK}/out" || status=$?
check "allowlist entry without a reviewer is rejected" "$(grep -c 'missing reviewer' "${WORK}/stderr")/${status}" "1/1"

printf 'exceptions:\n  - package: x@1\n    rule: typosquatting\n    reviewer: a\n    date: yesterday\n' > "${WORK}/bad.yml"
status=0; gate --fail-on-severity high --allowlist "${WORK}/bad.yml" > "${WORK}/out" || status=$?
check "allowlist entry with a bad date is rejected" "$(grep -c 'date must be YYYY-MM-DD' "${WORK}/stderr")/${status}" "1/1"

# Allowlist only the first npm rule, then both rules for another version.
"${BIN}/python" -I -c 'import yaml,sys; d=yaml.safe_load(open(sys.argv[1])); d["exceptions"]=d["exceptions"][:1]; yaml.safe_dump(d, open(sys.argv[2], "w"))' \
  "${HERE}/fixtures/allowlist.yml" "${WORK}/partial.yml"
status=0; gate --fail-on-severity high --allowlist "${WORK}/partial.yml" > "${WORK}/out" || status=$?
check "allowlisting one of two rules clears nothing" "$(count blocking)/${status}" "2/1"
sed 's/fixture-postinstall@0.0.1/fixture-postinstall@0.0.2/' "${HERE}/fixtures/allowlist.yml" > "${WORK}/other.yml"
status=0; gate --fail-on-severity high --allowlist "${WORK}/other.yml" > "${WORK}/out" || status=$?
check "an exception for another version clears nothing" "$(count blocking)/${status}" "2/1"

# Synthetic results: one package GuardDog could not analyse, one with no result, one suspicious.
RESULTS="${WORK}/synthetic"; mkdir -p "${RESULTS}"; cp "${WORK}/sources.json" "${WORK}/sources.fixtures.json"; echo '{}' > "${WORK}/sources.json"
printf '[{"dependency": "broken", "version": "1.0.0", "result": {"errors": {"download": "timeout"}}}, {"dependency": "empty", "version": "2.0.0", "result": {}}]' > "${RESULTS}/pypi-0.json"
status=0; gate --fail-on-severity high > "${WORK}/out" || status=$?
check "unanalysed packages block at fail-on-severity high" "$(count blocking)/$(count error)/${status}" "2/2/1"
status=0; gate --fail-on-severity none > "${WORK}/out" || status=$?
check "unanalysed packages only report at fail-on-severity none" "$(count blocking)/$(count error)/${status}" "0/2/0"
printf 'exceptions:\n  - package: broken@1.0.0\n    rule: unanalysed\n    reviewer: a\n    date: 2026-12-09\n  - package: empty@2.0.0\n    rule: unanalysed\n    reviewer: a\n    date: 2026-12-09\n' > "${WORK}/unanalysed.yml"
status=0; gate --fail-on-severity high --allowlist "${WORK}/unanalysed.yml" > "${WORK}/out" || status=$?
check "an \`unanalysed\` exception clears it" "$(count blocking)/${status}" "0/0"
printf '[{"dependency": "odd", "version": "1.0.0", "result": {"risk_score": {"label": "suspicious", "score": 5}, "risks": [{"threat_rule": "typosquatting", "severity": "medium"}]}}]' > "${RESULTS}/pypi-0.json"
status=0; gate --fail-on-severity medium > "${WORK}/out" || status=$?
check "suspicious blocks at fail-on-severity medium" "$(count blocking)/${status}" "1/1"
status=0; gate --fail-on-severity high > "${WORK}/out" || status=$?
check "suspicious only reports at fail-on-severity high" "$(count blocking)/$(count flagged)/${status}" "0/1/0"

# A listed pin with no GuardDog result (registry lookup failed) blocks.
printf '{"pypi:Odd@1.0.0": "requirements.txt", "npm:gone@3.0.0": "package-lock.json"}' > "${WORK}/sources.json"
status=0; gate --fail-on-severity high > "${WORK}/out" || status=$?
check "a listed pin with no result blocks; PyPI names compare normalised" "$(count blocking)/$(count error)/${status}" "1/1/1"
printf '{"npm:gone@3.0.0": "https://npm.internal.example/gone-3.0.0.tgz"}' > "${WORK}/private.json"
status=0; gate --fail-on-severity high > "${WORK}/out" || status=$?
check "a private-registry pin blocks as unanalysed and names its origin" "$(count blocking)/${status}/$(grep -c 'gone@3.0.0: from https://npm.internal.example' "${WORK}/stderr")" "1/1/1"
rm "${WORK}/private.json"

# An exception scoped to another ecosystem clears nothing; one the PR adds is called out.
echo '{}' > "${WORK}/sources.json"
printf 'exceptions:\n  - package: odd@1.0.0\n    rule: typosquatting\n    ecosystem: npm\n    reviewer: a\n    date: 2026-12-09\n' > "${WORK}/eco.yml"
status=0; gate --fail-on-severity medium --allowlist "${WORK}/eco.yml" > "${WORK}/out" || status=$?
check "an npm-scoped exception does not clear a PyPI package" "$(count blocking)/${status}" "1/1"
REPO="${WORK}/repo"; mkdir -p "${REPO}"; git -C "${REPO}" init -q
printf 'exceptions: []\n' > "${REPO}/.guarddog-allowlist.yml"; git -C "${REPO}" add -A
git -C "${REPO}" -c user.name=t -c user.email=t@example.com commit -qm base
sed 's/ecosystem: npm/ecosystem: pypi/' "${WORK}/eco.yml" > "${REPO}/.guarddog-allowlist.yml"
status=0; (cd "${REPO}" && "${BIN}/python" -I "${ACTION}/gate.py" --results "${RESULTS}" --sources "${WORK}/sources.json" \
  --fail-on-severity medium --allowlist .guarddog-allowlist.yml --base "$(git rev-parse HEAD)" > "${WORK}/out" 2>"${WORK}/stderr") || status=$?
check "an exception added in the PR clears but is called out" "$(count blocking)/${status}/$(grep -c '^::warning.*added in this PR' "${WORK}/stderr")" "0/0/1"

exit "${fail}"
