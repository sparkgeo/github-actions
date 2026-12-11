#!/usr/bin/env bash
# End-of-life check (issue #230) against recorded endoflife.date responses
# (fixtures/api, fetched 2026-10-15) with the date fixed at 2026-10-15:
#   python 3.8 (.python-version)         end of life 2024-10-07  -> eol
#   go 1.25 (.tool-versions)             end of life 2026-08-19  -> eol
#   postgresql 14 (db/Dockerfile)        end of life 2026-11-12  -> warn (28 days)
#   python 3.12, nodejs 22 (x2), go 1.27                          -> ok
# plus the explicit products input, production false, and a fail-open run
# where the API is unreachable but the cache holds the last response. The issue
# step runs twice against a fake gh: the first run opens one issue per
# end-of-life cycle, the second updates them instead of opening duplicates.
# Then edge cases built in a temp dir (so no malformed manifest is committed):
# malformed and non-object manifests, ranges with the upper bound first, an
# invalid product name, date boundaries and eol: true; a severity change, a
# closed or unlabelled issue with the same title, and a public repo.
set -euo pipefail
export EOL_RETRY_SECONDS=0
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EOL="${HERE}/../../.github/actions/eol-check/eol.py"
WORK="$(mktemp -d)"
trap 'find "${WORK}" -delete' EXIT
API="file://${HERE}/fixtures/api/{}.json"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }
run() { python3 -I "${EOL}" --root "${HERE}/fixtures/repo" --out "${WORK}/report.json" --today 2026-10-15 "$@" 2>"${WORK}/stderr"; }
status_of() { jq -r '[.[] | "\(.product):\(.cycle):\(.status)\(if .severity != "" then ":" + .severity else "" end)"] | sort | join(" ")' "${WORK}/report.json"; }

run --api "${API}" --cache "${WORK}/cache" > "${WORK}/out"
check "detection and classification" "$(status_of)" \
  "go:1.25:eol:high go:1.27:ok nodejs:22:ok nodejs:22:ok postgresql:14:warn python:3.12:ok python:3.8:eol:high"
check "counts" "$(tr '\n' ' ' < "${WORK}/out")" "eol-count=2 warn-count=1 unknown-count=0 "
check "annotation on the Dockerfile" "$(grep -c '::warning file=[^,]*db/Dockerfile,title=eol-check::postgresql 14' "${WORK}/stderr")" "1"

run --api "${API}" --production false --products python:3.11 > "${WORK}/out"
check "explicit products win and production false is medium" "$(status_of | tr ' ' '\n' | grep -c '^python:3.11:ok$')/$(status_of | grep -o 'go:1.25:eol:[a-z]*')/$(status_of | grep -c 'python:3.8')" \
  "1/go:1.25:eol:medium/0"

run --api "file://${WORK}/nowhere/{}.json" --cache "${WORK}/cache" > "${WORK}/out"
check "unreachable API falls back to the cache" "$(tr '\n' ' ' < "${WORK}/out")/$(grep -c 'using the cached response' "${WORK}/stderr")" \
  "eol-count=2 warn-count=1 unknown-count=0 /4"

run --api "file://${WORK}/nowhere/{}.json" --cache "${WORK}/empty" > "${WORK}/out"
check "unreachable API with no cache fails open" "$(tr '\n' ' ' < "${WORK}/out")" "eol-count=0 warn-count=0 unknown-count=7 "

run --api "${API}" > /dev/null
echo '[]' > "${WORK}/issues.json"
issues() { PATH="${HERE}/fake-gh:${PATH}" FAKE_GH_STATE="${WORK}/issues.json" FAKE_GH_LOG="${WORK}/gh.log" REPO=o/r \
  REPORT="${WORK}/report.json" RUN_URL=https://example.invalid/run bash "${HERE}/../../.github/actions/eol-check/issues.sh" > /dev/null; }
issues
check "first run opens one issue per end-of-life cycle" "$(grep '^create' "${WORK}/gh.log" | sort | tr '\n' ';')" \
  "create End of life: go 1.25 [security-finding,sla:high,end-of-life];create End of life: python 3.8 [security-finding,sla:high,end-of-life];"
: > "${WORK}/gh.log"
issues
check "second run updates instead of duplicating" "$(grep -c '^create' "${WORK}/gh.log" || true)/$(grep -c '^edit' "${WORK}/gh.log")" "0/2"
check "report rows say where the answer came from" "$(jq -r '[.[].response] | unique | join(",")' "${WORK}/report.json")" "live"

# Severity change: production false moves sla:high to sla:medium on the open issues.
run --api "${API}" --production false > /dev/null
: > "${WORK}/gh.log"
issues
check "severity change swaps the sla label" "$(grep -c '^edit [0-9]* +sla:medium -sla:high' "${WORK}/gh.log")/$(jq -r '[.[] | .labels[].name | select(startswith("sla:"))] | unique | join(",")' "${WORK}/issues.json")" \
  "2/sla:medium"

# A closed issue, or an open one without the end-of-life label, is not the finding's issue.
run --api "${API}" > /dev/null
jq -n '[{number: 1, title: "End of life: go 1.25", state: "closed", labels: [{name: "end-of-life"}]},
        {number: 2, title: "End of life: python 3.8", state: "open", labels: [{name: "question"}]}]' > "${WORK}/issues.json"
: > "${WORK}/gh.log"
issues
check "closed or unlabelled issue with the same title is not reused" "$(grep -c '^create' "${WORK}/gh.log")/$(grep -c '^edit' "${WORK}/gh.log" || true)" "2/0"

: > "${WORK}/gh.log"
FAKE_GH_PRIVATE=false issues
check "public repo opens no issue and creates no label" "$(wc -l < "${WORK}/gh.log" | tr -d ' ')" "0"

# Edge cases. API: the recorded responses plus a hand-written product with boundary dates.
mkdir -p "${WORK}/api" "${WORK}/edge/a" "${WORK}/edge/b" "${WORK}/edge/c" "${WORK}/edge/d"
cp "${HERE}"/fixtures/api/*.json "${WORK}/api/"
cat > "${WORK}/api/boundary.json" <<'JSON'
[{"cycle": "6", "eol": false}, {"cycle": "5", "eol": true}, {"cycle": "4", "eol": "2027-01-14"},
 {"cycle": "3", "eol": "2027-01-13"}, {"cycle": "2", "eol": "2026-10-16"}, {"cycle": "1", "eol": "2026-10-15"}]
JSON
printf '[project\n' > "${WORK}/edge/a/pyproject.toml"
printf '[project]\nrequires-python = "<3.13,>=3.8"\n' > "${WORK}/edge/b/pyproject.toml"
printf '[1, 2]\n' > "${WORK}/edge/c/package.json"
printf '{"engines": {"node": ">=18 <21 || ^16"}}\n' > "${WORK}/edge/d/package.json"
printf '../../tmp/x 1.0\n' > "${WORK}/edge/.tool-versions"
python3 -I "${EOL}" --root "${WORK}/edge" --out "${WORK}/report.json" --today 2026-10-15 --api "file://${WORK}/api/{}.json" \
  --products boundary:1,boundary:2,boundary:3,boundary:4,boundary:5,boundary:6 > "${WORK}/out" 2> "${WORK}/stderr"
check "malformed and non-object manifests are skipped with a warning" "$(grep -c 'cannot parse' "${WORK}/stderr")/$(grep -c 'a/pyproject.toml' "${WORK}/stderr")" "1/1"
check "a range is read as its lowest allowed version" "$(status_of | tr ' ' '\n' | grep -E '^(python|nodejs):' | tr '\n' ' ')" "nodejs:16:eol:high python:3.8:eol:high "
check "an invalid product name is skipped" "$(grep -c "skipped product name '../../tmp/x'" "${WORK}/stderr")" "1"
check "date boundaries and eol true" "$(jq -r '[.[] | select(.product == "boundary") | "\(.cycle)=\(.status)"] | join(" ")' "${WORK}/report.json")" \
  "1=eol 2=warn 3=warn 4=ok 5=eol 6=ok"
check "eol true has no date in the message" "$(grep -c 'boundary 5 reached end of life (endoflife.date gives no date)' "${WORK}/stderr")" "1"
python3 -I "${EOL}" --root "${WORK}/empty-root" --out "${WORK}/report.json" --today 2026-10-15 --api "file://${WORK}/api/{}.json" \
  --products postgresql:14 --warn-days 10 > /dev/null 2>&1 || true
check "warn-days narrows the warning window" "$(status_of)" "postgresql:14:ok"

exit "${fail}"
