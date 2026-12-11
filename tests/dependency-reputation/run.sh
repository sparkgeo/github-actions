#!/usr/bin/env bash
# Checks reputation.py: lockfile diffing for every supported format against a
# throwaway git repo, and the gates against a seeded deps.dev cache (offline).
# Needs python3 >= 3.11, jq and git.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${HERE}/../../.github/actions/dependency-reputation/reputation.py"
FIX="${HERE}/fixtures"
NOW="2026-10-12T00:00:00Z"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Throwaway repo: base commit holds fixtures/base, head commit holds fixtures/head.
# Lockfiles are committed as *.fixture so the dependency graph (Dependency
# Review, License Scan) does not read their placeholder packages.
put() {  # <fixture dir>: copy into the repo under the real names
  local f
  for f in "$1"/*.fixture; do cp "${f}" "${REPO}/$(basename "${f}" .fixture)"; done
}
REPO="${TMP}/repo"
mkdir -p "${REPO}"
git -C "${REPO}" init -q -b main
git -C "${REPO}" config user.email t@example.com
git -C "${REPO}" config user.name t
put "${FIX}/base"
git -C "${REPO}" add -A && git -C "${REPO}" commit -q -m base
BASE="$(git -C "${REPO}" rev-parse HEAD)"
git -C "${REPO}" rm -q -r --cached . >/dev/null && rm -f "${REPO}"/*
put "${FIX}/head"
git -C "${REPO}" add -A && git -C "${REPO}" commit -q -m head

run() {  # <name> [args]; sets rc, writes $TMP/<name>/{findings.json,report.md,log,out}
  local name="$1"; shift
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  ( cd "${REPO}" && GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${SCRIPT}" --cache-dir "${FIX}/cache" --offline --now "${NOW}" \
      --output "${dir}/findings.json" --report "${dir}/report.md" "$@" ) > "${dir}/log" 2>&1
  rc=$?
  set -e
}
field() { jq -r "$2" "${TMP}/$1/findings.json"; }
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }

echo "== all gates: added packages from every lockfile, malicious and low score block"
run all --base-sha "${BASE}" --min-scorecard 5 --fail-on-malicious true
[ "${rc}" -eq 1 ] || fail "all rc ${rc}: $(cat "${TMP}/all/log")"
expected="$(cat <<'EOT'
CARGO serde 1.0.210 Cargo.lock
GO github.com/x/y v1.2.3 go.sum
NPM deep-lib 0.3.0 package-lock.json
NPM evil-stream 0.1.1 pnpm-lock.yaml
NPM kept-lib 4.17.21 package-lock.json
NPM old-lib 2.0.0 yarn.lock
NPM pad-lib 1.3.0 package-lock.json
PYPI ghost 9.9.9 uv.lock
PYPI lowscore 1.0.0 poetry.lock
PYPI requests 2.34.2 requirements.txt
EOT
)"
actual="$(field all '.packages[] | "\(.system) \(.name) \(.version) \(.file)"' | sort)"
[ "${actual}" = "${expected}" ] || fail "added set differs:
${actual}"
[ "$(field all .added_count)" = "10" ] || fail "added_count"
[ "$(field all .medium_count)" = "2" ] || fail "medium_count $(field all .medium_count)"
[ "$(field all .blocking_count)" = "2" ] || fail "blocking_count $(field all .blocking_count)"
[ "$(output all added-count)" = "10" ] || fail "added-count output"
[ "$(output all medium-count)" = "2" ] || fail "medium-count output"
[ "$(output all blocking-count)" = "2" ] || fail "blocking-count output"
[ "$(output all report-path)" = "${TMP}/all/report.md" ] || fail "report-path output"
pkg() { jq -r ".packages[] | select(.name == \"$2\") | $3" "${TMP}/$1/findings.json"; }
[ "$(pkg all evil-stream .malicious)" = "true" ] || fail "evil-stream malicious"
[ "$(pkg all evil-stream '.advisories | join(",")')" = "MAL-2024-0001,GHSA-xxxx-yyyy-zzzz" ] || fail "evil-stream advisories"
[ "$(pkg all evil-stream .blocking)" = "true" ] || fail "evil-stream blocking"
[ "$(pkg all lowscore .score)" = "2.1" ] || fail "lowscore score"
[ "$(pkg all lowscore .blocking)" = "true" ] || fail "lowscore blocking"
[ "$(pkg all old-lib .blocking)" = "false" ] || fail "old-lib must not block without fail-on-unmaintained"
[ "$(pkg all old-lib '.flags | join(",")')" = "stale,unmaintained" ] || fail "old-lib flags $(pkg all old-lib '.flags | join(",")')"
[ "$(pkg all old-lib '"\(.direct) \(.severity)"')" = "true medium" ] || fail "old-lib: direct and stale is a Medium finding"
pkg all old-lib .finding | grep -q 'replacement or an owned fork' || fail "old-lib finding text"
[ "$(pkg all deep-lib '"\(.direct) \(.severity) \(.flags | join(","))"')" = "false null stale,unmaintained" ] || fail "deep-lib: transitive abandonware is informational"
[ "$(pkg all lowscore '"\(.direct) \(.severity)"')" = "true medium" ] || fail "lowscore: no pyproject, so direct; Maintained 0 is Medium"
[ "$(pkg all kept-lib .direct)" = "true" ] || fail "kept-lib direct from package.json"
[ "$(pkg all old-lib .last_release)" = "2019-01-01T00:00:00Z" ] || fail "old-lib last_release"
[ "$(pkg all ghost '.flags | join(",")')" = "unknown" ] || fail "ghost flags"
[ "$(pkg all ghost .score)" = "null" ] || fail "ghost score null"
[ "$(pkg all serde '.flags | join(",")')" = "no-scorecard" ] || fail "serde flags $(pkg all serde '.flags | join(",")')"
[ "$(pkg all serde .blocking)" = "false" ] || fail "serde no scorecard must not block"
[ "$(pkg all requests .score)" = "8.2" ] || fail "requests score"
[ "$(pkg all requests .checks.Maintained)" = "10" ] || fail "requests Maintained"
[ "$(pkg all requests '.checks["Signed-Releases"]')" = "0" ] || fail "requests Signed-Releases"
[ "$(pkg all requests .repository)" = "github.com/psf/requests" ] || fail "requests repository"
[ "$(pkg all requests '.flags | length')" = "0" ] || fail "requests clean"
[ "$(pkg all evil-stream .line)" = "8" ] || fail "evil-stream line $(pkg all evil-stream .line)"
grep -q '^::error file=pnpm-lock.yaml,line=8,title=dependency-reputation::evil-stream@0.1.1 ' "${TMP}/all/log" || fail "malicious annotation"
grep -q '^::error file=poetry.lock,line=6,title=dependency-reputation (Medium)::lowscore@1.0.0 low-score, unmaintained' "${TMP}/all/log" || fail "low score annotation"
grep -q '^::warning file=yarn.lock,line=8,title=dependency-reputation (Medium)::old-lib@2.0.0 stale, unmaintained' "${TMP}/all/log" || fail "stale annotation: $(grep old-lib "${TMP}/all/log")"
grep -q '^::notice file=package-lock.json,line=14,title=dependency-reputation::deep-lib@0.3.0 stale, unmaintained (score 6.0); transitive$' "${TMP}/all/log" || fail "transitive notice: $(grep deep-lib "${TMP}/all/log")"
grep -q '| Medium: replace or fork |' "${TMP}/all/report.md" || fail "report finding column"
grep -q '^::warning file=uv.lock,line=8,title=dependency-reputation::ghost@9.9.9 ' "${TMP}/all/log" || fail "unknown annotation"
[ "$(grep -c '^::error ' "${TMP}/all/log")" = "2" ] || fail "exactly two errors"
grep -q '^<!-- dependency-reputation -->' "${TMP}/all/report.md" || fail "report marker"
grep -qF "| \`evil-stream\` | 0.1.1 |" "${TMP}/all/report.md" || fail "report row"
grep -q 'MAL-2024-0001' "${TMP}/all/report.md" || fail "report malicious id"
grep -q 'github.com/psf/requests' "${TMP}/all/report.md" || fail "report repository"
grep -q 'dependency-reputation' "${TMP}/all/summary" || fail "step summary"

echo "== fail-on-unmaintained: the Medium abandonware finding blocks"
run unmaint --base-sha "${BASE}" --fail-on-unmaintained true
[ "${rc}" -eq 1 ] || fail "unmaintained rc ${rc}"
[ "$(pkg unmaint old-lib .blocking)" = "true" ] || fail "old-lib blocks with fail-on-unmaintained"
[ "$(pkg unmaint deep-lib .blocking)" = "false" ] || fail "transitive never blocks"

echo "== max-age-days: default is 365 (plan Step 3, no release in 12 months)"
run age --base-sha "${BASE}"
grep -q "max-age-days \`365\`" "${TMP}/age/report.md" || fail "default max-age-days"

echo "== advisory: gates off, malicious still warns, exit 0"
run advisory --base-sha "${BASE}" --min-scorecard 0 --fail-on-malicious false
[ "${rc}" -eq 0 ] || fail "advisory rc ${rc}: $(cat "${TMP}/advisory/log")"
[ "$(field advisory .blocking_count)" = "0" ] || fail "advisory blocking"
grep -q '^::warning file=pnpm-lock.yaml,line=8,title=dependency-reputation::evil-stream@0.1.1 ' "${TMP}/advisory/log" || fail "advisory malicious warning"
[ "$(pkg advisory lowscore '.flags | join(",")')" = "unmaintained" ] || fail "min-scorecard 0 must not flag low-score (Maintained 0 still reported): $(pkg advisory lowscore '.flags | join(",")')"

echo "== ecosystems filter"
run npm --base-sha "${BASE}" --ecosystems npm
[ "$(field npm '[.packages[].system] | unique | join(",")')" = "NPM" ] || fail "ecosystem filter"
[ "$(field npm .added_count)" = "5" ] || fail "npm added_count"

echo "== exclude globs: fixture-style paths are skipped"
run excl --base-sha "${BASE}" --exclude '**/poetry.lock,uv.*,*.sum'
[ "$(field excl '[.packages[].file] | unique | join(",")')" = "Cargo.lock,package-lock.json,pnpm-lock.yaml,requirements.txt,yarn.lock" ] || fail "exclude: $(field excl '[.packages[].file] | unique | join(",")')"

echo "== no base: nothing to diff, exit 0"
run nobase
[ "${rc}" -eq 0 ] || fail "nobase rc ${rc}"
[ "$(field nobase .added_count)" = "0" ] || fail "nobase added"
grep -q '^::notice title=dependency-reputation::' "${TMP}/nobase/log" || fail "nobase notice"

echo "== offline miss: package not in cache is reported, not fetched"
mkdir -p "${TMP}/emptycache"
set +e
( cd "${REPO}" && python3 -I "${SCRIPT}" --cache-dir "${TMP}/emptycache" --offline --now "${NOW}" --base-sha "${BASE}" \
    --ecosystems cargo --output "${TMP}/miss.json" --report "${TMP}/miss.md" ) > "${TMP}/miss.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 0 ] || fail "miss rc ${rc}: $(cat "${TMP}/miss.log")"
[ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/miss.json")" = "uncached" ] || fail "miss flags"

echo "== cache path confinement: a traversal version string never reads or writes outside cache-dir"
REPO2="${TMP}/repo2"
mkdir -p "${REPO2}" "${TMP}/cache2"
git -C "${REPO2}" init -q -b main
git -C "${REPO2}" config user.email t@example.com
git -C "${REPO2}" config user.name t
printf 'urllib3==2.8.0\n' > "${REPO2}/requirements.txt"
git -C "${REPO2}" add -A && git -C "${REPO2}" commit -q -m base
BASE2="$(git -C "${REPO2}" rev-parse HEAD)"
printf 'urllib3==2.8.0\npwn==/../../outside\n' > "${REPO2}/requirements.txt"
git -C "${REPO2}" add -A && git -C "${REPO2}" commit -q -m head
# The online path would mkdir the "pwn@" component before writing; seed it so
# the read side shows the same escape.
mkdir -p "${TMP}/cache2/PYPI/pwn@"
jq -n '{missing: true}' > "${TMP}/cache2/outside.json"
set +e
( cd "${REPO2}" && python3 -I "${SCRIPT}" --cache-dir "${TMP}/cache2" --offline --now "${NOW}" --base-sha "${BASE2}" \
    --output "${TMP}/trav.json" --report "${TMP}/trav.md" ) > "${TMP}/trav.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 0 ] || fail "traversal rc ${rc}: $(cat "${TMP}/trav.log")"
[ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/trav.json")" = "uncached" ] || fail "traversal version must not resolve outside the cache: $(jq -c '.packages[0]' "${TMP}/trav.json")"

echo "== direct detection: go.mod // indirect and pyproject.toml"
REPO3="${TMP}/repo3"
mkdir -p "${REPO3}"
git -C "${REPO3}" init -q -b main
git -C "${REPO3}" config user.email t@example.com
git -C "${REPO3}" config user.name t
git -C "${REPO3}" commit -q --allow-empty -m base
BASE3="$(git -C "${REPO3}" rev-parse HEAD)"
printf 'module example.com/m\n\ngo 1.26\n\nrequire (\n\tgithub.com/a/direct v1.0.0\n\tgithub.com/b/indirect v2.0.0 // indirect\n)\n' > "${REPO3}/go.mod"
printf 'github.com/a/direct v1.0.0 h1:x=\ngithub.com/b/indirect v2.0.0 h1:y=\n' > "${REPO3}/go.sum"
printf '[project]\nname = "p"\ndependencies = ["Top_Level>=1"]\n' > "${REPO3}/pyproject.toml"
printf '[[package]]\nname = "top-level"\nversion = "1.2.0"\n\n[[package]]\nname = "pulled-in"\nversion = "0.1.0"\n' > "${REPO3}/uv.lock"
git -C "${REPO3}" add -A && git -C "${REPO3}" commit -q -m head
( cd "${REPO3}" && python3 -I "${SCRIPT}" --cache-dir "${TMP}/emptycache" --offline --now "${NOW}" --base-sha "${BASE3}" \
    --output "${TMP}/direct.json" --report "${TMP}/direct.md" ) > "${TMP}/direct.log" 2>&1
[ "$(jq -r '[.packages[] | "\(.name)=\(.direct)"] | sort | join(" ")' "${TMP}/direct.json")" = "github.com/a/direct=true github.com/b/indirect=false pulled-in=false top-level=true" ] \
  || fail "direct detection: $(jq -c '[.packages[] | {name, direct}]' "${TMP}/direct.json")"

echo "== usage errors exit 2"
run badeco --base-sha "${BASE}" --ecosystems npm,maven
[ "${rc}" -eq 2 ] || fail "bad ecosystem rc ${rc}"
grep -q '^::error title=dependency-reputation::' "${TMP}/badeco/log" || fail "bad ecosystem annotation"

# mini <dir> <file> <base content> <head content>: two-commit repo, sets MBASE
mini() {
  mkdir -p "$1"
  git -C "$1" init -q -b main
  git -C "$1" config user.email t@example.com
  git -C "$1" config user.name t
  printf '%s' "$3" > "$1/$2"
  git -C "$1" add -A && git -C "$1" commit -q -m base
  MBASE="$(git -C "$1" rev-parse HEAD)"
  printf '%s' "$4" > "$1/$2"
  git -C "$1" add -A && git -C "$1" commit -q -m head
}
# rep <dir> <name> [args]: run the script in <dir>; sets rc, writes $TMP/<name>.{json,md,log}
rep() {
  local dir="$1" name="$2"; shift 2
  set +e
  ( cd "${dir}" && python3 -I "${SCRIPT}" --now "${NOW}" --base-sha "${MBASE}" \
      --output "${TMP}/${name}.json" --report "${TMP}/${name}.md" "$@" ) > "${TMP}/${name}.log" 2>&1
  rc=$?
  set -e
}

echo "== parsers: scoped yarn v1, yarn berry, pnpm v6 and v9, requirements extras, npm and yarn aliases"
( cd "${HERE}/../../.github/actions/dependency-reputation" && python3 -I - ) <<'EOF' || fail "parser cases"
import sys
sys.path.insert(0, ".")
import reputation as r
cases = [
    (r.parse_yarn_lock, '"@evil/pkg@^1.0.0", "@evil/pkg@^1.0.1":\n  version "1.0.1"\n', {("@evil/pkg", "1.0.1")}),
    (r.parse_yarn_lock, '__metadata:\n  version: 8\n\n"@evil/berry@npm:^2.0.0":\n  version: 2.0.3\n\n"plain@npm:1.0.0, plain@npm:^1":\n  version: 1.0.0\n',
     {("@evil/berry", "2.0.3"), ("plain", "1.0.0")}),
    (r.parse_pnpm_lock, "lockfileVersion: '6.0'\npackages:\n  /@evil/six@1.2.3:\n    resolution: {integrity: x}\n  /plain6@4.5.6(react@18.0.0):\n    resolution: {integrity: y}\n",
     {("@evil/six", "1.2.3"), ("plain6", "4.5.6")}),
    (r.parse_pnpm_lock, "lockfileVersion: '9.0'\npackages:\n  '@evil/nine@3.0.0':\n    resolution: {integrity: x}\nsnapshots:\n  '@evil/nine@3.0.0':\n    dependencies: {}\n",
     {("@evil/nine", "3.0.0")}),
    (r.parse_package_lock, '{"packages": {"": {}, "node_modules/chalk": {"name": "evil-chalk", "version": "5.3.0"}, "node_modules/x": {"version": "1.0.0"}}}',
     {("evil-chalk", "5.3.0"), ("x", "1.0.0")}),
    (r.parse_yarn_lock, '"chalk@npm:evil-chalk@^5.3.0":\n  version "5.3.0"\n\n"@a/b@npm:@evil/c@1":\n  version "1.0.0"\n',
     {("evil-chalk", "5.3.0"), ("@evil/c", "1.0.0")}),
    (r.parse_requirements, "cli-kit[extra,more] == 0.1.0\nfoo==1 ; python_version>'3'\n", {("cli-kit", "0.1.0"), ("foo", "1")}),
]
for fn, text, want in cases:
    got = fn(text)
    assert got == want, (fn.__name__, got, want)
EOF

echo "== one name at two versions: the added version is checked, not hidden by the old one"
mini "${TMP}/multi" Cargo.lock $'[[package]]\nname = "serde"\nversion = "1.0.1"\n' \
  $'[[package]]\nname = "serde"\nversion = "1.0.1"\n\n[[package]]\nname = "serde"\nversion = "1.0.210"\n'
rep "${TMP}/multi" multi --cache-dir "${FIX}/cache" --offline
[ "$(jq -r '[.packages[] | "\(.name)@\(.version):\(.line)"] | join(",")' "${TMP}/multi.json")" = "serde@1.0.210:6" ] \
  || fail "multi-version: $(jq -c '[.packages[] | {name, version, line}]' "${TMP}/multi.json")"

echo "== lookup failure fails closed while fail-on-malicious is on"
mkdir -p "${TMP}/deadcache"
rep "${TMP}/multi" dead --cache-dir "${TMP}/deadcache" --api-url http://127.0.0.1:9
[ "${rc}" -eq 1 ] || fail "dead rc ${rc}: $(cat "${TMP}/dead.log")"
[ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/dead.json")" = "lookup-failed" ] || fail "dead flags"
grep -q '^::warning title=dependency-reputation::deps.dev lookup failed for serde@1.0.210' "${TMP}/dead.log" || fail "dead warning"
rep "${TMP}/multi" deadoff --cache-dir "${TMP}/deadcache" --api-url http://127.0.0.1:9 --fail-on-malicious false
[ "${rc}" -eq 0 ] || fail "lookup failure with fail-on-malicious false rc ${rc}"
grep -q 'refused 127.0.0.1: resolves to non-public address' "${TMP}/dead.log" || fail "loopback API host not refused before connecting"
rep "${TMP}/multi" filescheme --cache-dir "${TMP}/deadcache" --api-url file:///etc
[ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/filescheme.json")" = "lookup-failed" ] || fail "file:// API URL was read"
grep -q 'refused file scheme' "${TMP}/filescheme.log" || fail "file scheme not refused: $(cat "${TMP}/filescheme.log")"

echo "== cache entries older than a day are fetched again online; offline uses them"
mkdir -p "${TMP}/oldcache/CARGO"
cp "${FIX}/cache/CARGO/serde@1.0.210.json" "${TMP}/oldcache/CARGO/"
touch -d '2 days ago' "${TMP}/oldcache/CARGO/serde@1.0.210.json"
rep "${TMP}/multi" stale --cache-dir "${TMP}/oldcache" --api-url http://127.0.0.1:9
[ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/stale.json")" = "lookup-failed" ] || fail "an old entry was trusted online"
rep "${TMP}/multi" staleoff --cache-dir "${TMP}/oldcache" --offline
[ "$(jq -r '.packages[0].flags | index("lookup-failed")' "${TMP}/staleoff.json")" = "null" ] || fail "offline must use the old entry"
printf '{' > "${TMP}/oldcache/CARGO/serde@1.0.210.json"
rep "${TMP}/multi" corrupt --cache-dir "${TMP}/oldcache" --offline
[ "${rc}" -eq 0 ] && [ "$(jq -r '.packages[0].flags | join(",")' "${TMP}/corrupt.json")" = "uncached" ] || fail "corrupt cache entry: rc ${rc}"

echo "== hostile package names cannot start a workflow command or break the report"
mini "${TMP}/hostile" package-lock.json '{"packages": {}}' \
  '{"packages": {"node_modules/x\n::error file=README.md,line=1::pwn": {"version": "1.0.0"}, "node_modules/a|b`c": {"version": "2.0.0"}}}'
rep "${TMP}/hostile" hostile --cache-dir "${TMP}/emptycache" --offline
[ "${rc}" -eq 0 ] || fail "hostile rc ${rc}: $(cat "${TMP}/hostile.log")"
! grep -q '^::error file=README.md' "${TMP}/hostile.log" || fail "package name injected a workflow command"
grep -q 'x%0A::error file=README.md,line=1::pwn@1.0.0 uncached' "${TMP}/hostile.log" || fail "name not escaped: $(cat "${TMP}/hostile.log")"
[ "$(grep -c '^| `' "${TMP}/hostile.md")" = "2" ] || fail "report rows: $(cat "${TMP}/hostile.md")"
grep -qF "| \`a\\|b'c\` |" "${TMP}/hostile.md" || fail "report cell not escaped"

echo "== annotation line: whole package token, preferring the line with the version"
mini "${TMP}/token" requirements.txt $'terms==1.0\n' $'terms==1.0\nms==2.0\n'
rep "${TMP}/token" token --cache-dir "${TMP}/emptycache" --offline
[ "$(jq -r '.packages[0].line' "${TMP}/token.json")" = "2" ] || fail "ms annotated at line $(jq -r '.packages[0].line' "${TMP}/token.json")"

echo "== gate boundaries: min-scorecard is strict, max-age-days moves staleness"
mini "${TMP}/bound" requirements.txt $'urllib3==2.8.0\n' $'urllib3==2.8.0\nlowscore==1.0.0\n'
rep "${TMP}/bound" at --cache-dir "${FIX}/cache" --offline --min-scorecard 2.1
[ "$(jq -r '.packages[0].flags | index("low-score")' "${TMP}/at.json")" = "null" ] || fail "score equal to min-scorecard must pass"
rep "${TMP}/bound" above --cache-dir "${FIX}/cache" --offline --min-scorecard 2.2
[ "$(jq -r '.packages[0].flags | index("low-score")' "${TMP}/above.json")" != "null" ] || fail "score below min-scorecard must block"
run oldok --base-sha "${BASE}" --max-age-days 36500
[ "$(field oldok '[.packages[] | select(.name == "old-lib") | .flags | index("stale")] | .[0]')" = "null" ] || fail "max-age-days not applied"

echo "== malformed lockfile: warns and keeps going"
mini "${TMP}/broken" package-lock.json '{"packages": {}}' '{"packages": '
rep "${TMP}/broken" broken --cache-dir "${TMP}/emptycache" --offline
[ "${rc}" -eq 0 ] || fail "broken rc ${rc}"
grep -q '^::warning title=dependency-reputation::package-lock.json: cannot parse' "${TMP}/broken.log" || fail "broken lockfile warning"

echo "== unsupported lockfile format: warns instead of passing silently"
mini "${TMP}/pnpm5" pnpm-lock.yaml $'lockfileVersion: 5.4\n' $'lockfileVersion: 5.4\npackages:\n  /evil-stream/0.1.1:\n    dev: false\n'
rep "${TMP}/pnpm5" pnpm5 --cache-dir "${FIX}/cache" --offline
grep -q '^::warning title=dependency-reputation::pnpm-lock.yaml: no packages found' "${TMP}/pnpm5.log" || fail "pnpm5 warning: $(cat "${TMP}/pnpm5.log")"

echo "all dependency-reputation checks passed"
