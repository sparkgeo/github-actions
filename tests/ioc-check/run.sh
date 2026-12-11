#!/usr/bin/env bash
# Checks ioc_check.py against fixture feeds and one source fixture per
# extractor row of issue #110. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="${HERE}/../../.github/actions/ioc-check/ioc_check.py"
FIX="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Manifests are committed as *.fixture so the dependency graph (Dependency
# Review, License Scan) does not read their fake C2 dependencies; restore the
# real names in a copy.
SRC="${TMP}/src"
cp -R "${FIX}/src" "${SRC}"
find "${SRC}" -name '*.fixture' -exec sh -c 'mv "$1" "${1%.fixture}"' _ {} \;

run() {  # <name> <root> [extra args]; sets rc, writes $TMP/<name>/{findings.json,report.md,log,out}
  local name="$1" root="$2"; shift 2
  local dir="${TMP}/${name}"
  mkdir -p "${dir}"
  : > "${dir}/out"
  set +e
  GITHUB_OUTPUT="${dir}/out" GITHUB_STEP_SUMMARY="${dir}/summary" \
    python3 -I "${CHECK}" --feeds-dir "${FEEDS:-${FIX}/feeds}" --root "${root}" \
      --output "${dir}/findings.json" --report "${dir}/report.md" "$@" > "${dir}/log" 2>&1
  rc=$?
  set -e
}
field() { jq -r "$2" "${TMP}/$1/findings.json"; }
output() { grep "^$2=" "${TMP}/$1/out" | cut -d= -f2-; }

ALL="c2-ip,c2-domain,malware-url"

echo "== block on everything: every extractor row matches, exit 1"
run all "${SRC}" --block-on "${ALL}"
[ "${rc}" -eq 1 ] || fail "all rc ${rc}: $(cat "${TMP}/all/log")"
[ "$(field all .match_count)" = "9" ] || fail "all match_count $(field all .match_count): $(cat "${TMP}/all/log")"
[ "$(field all .blocking_count)" = "9" ] || fail "all blocking_count"
[ "$(output all match-count)" = "9" ] || fail "all match-count output"
[ "$(output all blocking-count)" = "9" ] || fail "all blocking-count output"
[ "$(output all report-path)" = "${TMP}/all/report.md" ] || fail "all report-path output"
expected="$(cat <<'EOT'
docker/Dockerfile:1 c2-domain threatfox registry.example
docker/Dockerfile:3 malware-url threatfox threatfox#1000003
go/go.mod:7 c2-domain threatfox c2.example
helm/values.yaml:4 c2-ip feodo 240.9.9.9
node/package.json:4 c2-domain threatfox c2.example
node/package.json:5 malware-url urlhaus urlhaus#3401
node/package.json:6 malware-url urlhaus https://mirror.example/
terraform/main.tf:3 c2-ip threatfox 240.1.2.3
terraform/main.tf:9 c2-domain threatfox c2.example
EOT
)"
actual="$(field all '.matches[] | "\(.file):\(.line) \(.category) \(.feed) \(.indicator)"' | sort)"
[ "${actual}" = "${expected}" ] || fail "all matches differ:
${actual}"
[ "$(field all '.matches[] | select(.file == "terraform/main.tf" and .line == 3) | .matched')" = "240.1.0.0/16" ] || fail "cidr containment reports the code CIDR"
[ "$(field all '.matches[] | select(.feed == "feodo") | .confidence')" = "100" ] || fail "confidence carried"
[ "$(field all '.matches[] | select(.feed == "feodo") | .first_seen')" = "2026-09-30T00:00:00Z" ] || fail "first_seen carried"
[ "$(field all '.snapshot.threatfox')" = "2026-10-07T05:17:40Z" ] || fail "snapshot fetched_at recorded"
[ "$(grep -c '^::error file=' "${TMP}/all/log")" = "9" ] || fail "all: expected 9 error annotations"
grep -q '^::error file=terraform/main.tf,line=3,title=ioc-check::' "${TMP}/all/log" || fail "annotation file/line"
grep -q 'ioc-check' "${TMP}/all/summary" || fail "step summary written"

echo "== redaction: URLs with a path never appear in logs, report or findings"
for f in log report.md findings.json summary; do
  ! grep -q 'payload.sh' "${TMP}/all/${f}" || fail "payload.sh leaked into ${f}"
  ! grep -q 'loader.bin' "${TMP}/all/${f}" || fail "loader.bin leaked into ${f}"
done
grep -q 'threatfox#1000003' "${TMP}/all/report.md" || fail "report lacks redacted threatfox id"
grep -qx 'Source: abuse.ch ThreatFox, Feodo Tracker, URLhaus.' "${TMP}/all/report.md" || fail "report lacks the abuse.ch attribution"
grep -q 'urlhaus#3401' "${TMP}/all/log" || fail "log lacks redacted urlhaus id"
grep -q 'https://mirror.example/' "${TMP}/all/report.md" || fail "host-only URL must not be redacted"
grep -q '^<!-- ioc-check -->' "${TMP}/all/report.md" || fail "report marker"
grep -q 'terraform/main.tf:9' "${TMP}/all/report.md" || fail "report file:line"

echo "== advisory: empty block-on warns and exits 0"
run advisory "${SRC}" --block-on ""
[ "${rc}" -eq 0 ] || fail "advisory rc ${rc}: $(cat "${TMP}/advisory/log")"
[ "$(field advisory .match_count)" = "9" ] || fail "advisory match_count"
[ "$(field advisory .blocking_count)" = "0" ] || fail "advisory blocking_count"
[ "$(grep -c '^::warning file=' "${TMP}/advisory/log")" = "9" ] || fail "advisory: expected 9 warnings"
! grep -q '^::error' "${TMP}/advisory/log" || fail "advisory must not emit errors"

echo "== block-on subset: only c2-ip blocks"
run subset "${SRC}" --block-on "c2-ip"
[ "${rc}" -eq 1 ] || fail "subset rc ${rc}"
[ "$(field subset .match_count)" = "9" ] || fail "subset match_count"
[ "$(field subset .blocking_count)" = "2" ] || fail "subset blocking_count $(field subset .blocking_count)"
[ "$(grep -c '^::error file=' "${TMP}/subset/log")" = "2" ] || fail "subset errors"
[ "$(grep -c '^::warning file=' "${TMP}/subset/log")" = "7" ] || fail "subset warnings"

echo "== paths and exclude globs"
run globs "${SRC}" --block-on "${ALL}" --paths '**/Dockerfile*,**/*.tf' --exclude 'terraform/**'
[ "${rc}" -eq 1 ] || fail "globs rc ${rc}"
[ "$(field globs '[.matches[].file] | unique | join(",")')" = "docker/Dockerfile" ] || fail "globs files $(field globs '[.matches[].file] | unique | join(",")')"

echo "== files-from: explicit file list (changed-only mode)"
printf 'helm/values.yaml\nmissing/file.yaml\n' > "${TMP}/list"
run listed "${SRC}" --block-on "${ALL}" --files-from "${TMP}/list"
[ "${rc}" -eq 1 ] || fail "listed rc ${rc}: $(cat "${TMP}/listed/log")"
[ "$(field listed .match_count)" = "1" ] || fail "listed match_count"

echo "== files-from: a ../ path or a symlinked directory out of the root is not read"
mkdir -p "${TMP}/outside"; printf 'c2.example\n' > "${TMP}/outside/values.yaml"
ln -s "${TMP}/outside" "${SRC}/helm/linked"
printf '../outside/values.yaml\nhelm/linked/values.yaml\n' > "${TMP}/escape.list"
run escape "${SRC}" --block-on "${ALL}" --paths '**' --files-from "${TMP}/escape.list"
{ [ "${rc}" -eq 0 ] && [ "$(field escape .files_scanned)" = "0" ]; } || fail "escape rc ${rc}, files $(field escape .files_scanned): $(cat "${TMP}/escape/log")"
rm "${SRC}/helm/linked"

echo "== clean tree: no matches, exit 0, resolved report"
run clean "${FIX}/clean" --block-on "${ALL}"
[ "${rc}" -eq 0 ] || fail "clean rc ${rc}: $(cat "${TMP}/clean/log")"
[ "$(field clean .match_count)" = "0" ] || fail "clean match_count"
grep -q '^<!-- ioc-check -->' "${TMP}/clean/report.md" || fail "clean report marker"
grep -qi 'no indicators' "${TMP}/clean/report.md" || fail "clean report wording"

echo "== usage errors exit 2"
run badcat "${SRC}" --block-on "c2-ip,ransom"
[ "${rc}" -eq 2 ] || fail "bad category rc ${rc}"
grep -q '^::error title=ioc-check::' "${TMP}/badcat/log" || fail "bad category annotation"
set +e
python3 -I "${CHECK}" --feeds-dir "${TMP}/nope" --root "${SRC}" --output "${TMP}/x.json" --report "${TMP}/x.md" --block-on "" > "${TMP}/nofeeds.log" 2>&1
rc=$?
set -e
[ "${rc}" -eq 2 ] || fail "missing feeds rc ${rc}"

echo "== matcher edges: broad CIDR, URL path digits, full stop, upper-case URL"
mkdir -p "${TMP}/edge"
cat > "${TMP}/edge/edge.tf" <<'EOF'
allow = "128.0.0.0/1"
see   = "http://240.1.1.1/12/file"
note  = "C2 is 240.9.9.9."
url   = "HTTPS://MIRROR.EXAMPLE/"
EOF
ln -s /nonexistent "${TMP}/edge/dangling.tf"
run edge "${TMP}/edge" --block-on "${ALL}"
[ "${rc}" -eq 1 ] || fail "edge rc ${rc}: $(cat "${TMP}/edge/log")"
got="$(field edge '[.matches[] | "\(.line) \(.feed)"] | join(",")')"
[ "${got}" = "3 feodo,4 urlhaus" ] || fail "edge matches ${got}"

echo "== crafted file name cannot start a workflow command"
mkdir -p "${TMP}/inj"
printf 'host = "c2.example"\n' > "${TMP}/inj/a,b::c"$'\n'"::error title=pwn::x.tf"
run inj "${TMP}/inj" --block-on c2-domain
[ "${rc}" -eq 1 ] || fail "inj rc ${rc}: $(cat "${TMP}/inj/log")"
! grep -q '^::error title=pwn' "${TMP}/inj/log" || fail "file name injected a workflow command"
grep -q '^::error file=a%2Cb%3A%3Ac%0A%3A%3Aerror title=pwn%3A%3Ax.tf,line=1,' "${TMP}/inj/log" \
  || fail "file name not escaped: $(cat "${TMP}/inj/log")"

echo "== NUL-separated list (git -z): non-ASCII and newline names are scanned"
printf 'host = "c2.example"\n' > "${TMP}/inj/café.tf"
printf '%s\0' "café.tf" "a,b::c"$'\n'"::error title=pwn::x.tf" "gone.tf" > "${TMP}/z.list"
run zlist "${TMP}/inj" --block-on c2-domain --files-from "${TMP}/z.list"
[ "$(field zlist '[.matches[].file] | length')" = "2" ] || fail "zlist files $(field zlist '[.matches[].file]')"
grep -q '^::warning title=ioc-check::1 listed path(s) not regular files' "${TMP}/zlist/log" || fail "zlist missing-path warning"
! grep -q '^::error title=pwn' "${TMP}/zlist/log" || fail "zlist injected a workflow command"

echo "== redaction: a query-only feed URL stays out of every output"
mkdir -p "${TMP}/feeds2" "${TMP}/q"
cp "${FIX}/feeds/"*.json "${TMP}/feeds2/"
jq '.entries += [{"value":"http://q.example?id=7","type":"url","confidence":100,"meta":{"id":"9001"}}]' \
  "${FIX}/feeds/urlhaus.json" > "${TMP}/feeds2/urlhaus.json"
printf 'fetch = "http://q.example?id=7"\n' > "${TMP}/q/main.tf"
FEEDS="${TMP}/feeds2" run query "${TMP}/q" --block-on malware-url
[ "${rc}" -eq 1 ] || fail "query rc ${rc}: $(cat "${TMP}/query/log")"
[ "$(field query '.matches[0].indicator')" = "urlhaus#9001" ] || fail "query indicator $(field query '.matches[0].indicator')"
! grep -rq 'id=7' "${TMP}/query/findings.json" "${TMP}/query/report.md" "${TMP}/query/log" || fail "query URL leaked"

echo "== feed snapshot problems: missing feed warns, broken feed exits 2"
mkdir -p "${TMP}/feeds3"
cp "${FIX}/feeds/feodo.json" "${TMP}/feeds3/"
FEEDS="${TMP}/feeds3" run onefeed "${SRC}" --block-on ""
[ "${rc}" -eq 0 ] || fail "onefeed rc ${rc}: $(cat "${TMP}/onefeed/log")"
grep -q '^::warning title=ioc-check::threatfox.json not in' "${TMP}/onefeed/log" || fail "missing feed warning"
grep -qx 'Source: abuse.ch Feodo Tracker.' "${TMP}/onefeed/report.md" || fail "onefeed attribution"
printf '{' > "${TMP}/feeds3/threatfox.json"
FEEDS="${TMP}/feeds3" run broken "${SRC}" --block-on ""
[ "${rc}" -eq 2 ] || fail "broken feed rc ${rc}: $(cat "${TMP}/broken/log")"
grep -q '^::error title=ioc-check::feed snapshot unreadable' "${TMP}/broken/log" || fail "broken feed annotation"
jq '.entries += [{"value":"240.7.7.7"}]' "${FIX}/feeds/feodo.json" > "${TMP}/feeds3/feodo.json"
cp "${FIX}/feeds/threatfox.json" "${TMP}/feeds3/"
FEEDS="${TMP}/feeds3" run notype "${SRC}" --block-on ""
[ "${rc}" -eq 2 ] || fail "entry without type rc ${rc}: $(cat "${TMP}/notype/log")"

echo "== feed CIDR, subdomain, IP boundaries, redaction without meta.id"
mkdir -p "${TMP}/feeds5" "${TMP}/more"
cp "${FIX}/feeds/"*.json "${TMP}/feeds5/"
jq '.entries += [{"value":"240.5.0.0/16","type":"cidr","confidence":90,"meta":{"id":"7001"}},
                 {"value":"http://dl2.example/stage2.bin","type":"url","confidence":90,"meta":{}}]' \
  "${FIX}/feeds/threatfox.json" > "${TMP}/feeds5/threatfox.json"
cat > "${TMP}/more/main.tf" <<'EOF'
a = "240.5.7.7"
b = "x.c2.example"
c = "1240.1.2.3 v240.1.2.3.4 240.1.2.30"
d = "http://dl2.example/stage2.bin"
EOF
FEEDS="${TMP}/feeds5" run more "${TMP}/more" --block-on ""
got="$(field more '[.matches[] | "\(.line) \(.category) \(.indicator)"] | join(",")')"
[ "${got}" = "1 c2-ip 240.5.0.0/16,2 c2-domain c2.example,4 malware-url threatfox#dl2.example/…" ] || fail "more matches ${got}"
! grep -rq 'stage2' "${TMP}/more/findings.json" "${TMP}/more/report.md" "${TMP}/more/log" || fail "fallback redaction leaked the path"

echo "== expired feed entries do not match; long reports are capped"
mkdir -p "${TMP}/feeds4" "${TMP}/many"
cp "${FIX}/feeds/"*.json "${TMP}/feeds4/"
jq '(.entries[] | select(.value == "240.9.9.9")) += {"expires_at": "2000-01-01T00:00:00Z"}' \
  "${FIX}/feeds/feodo.json" > "${TMP}/feeds4/feodo.json"
for i in $(seq 1 201); do echo "h${i} = \"c2.example\""; done > "${TMP}/many/main.tf"
echo 'ip = "240.9.9.9"' >> "${TMP}/many/main.tf"
FEEDS="${TMP}/feeds4" run many "${TMP}/many" --block-on ""
[ "$(field many .match_count)" = "201" ] || fail "many match_count $(field many .match_count)"
grep -q '^::warning title=ioc-check::feodo: 1 expired entries not checked' "${TMP}/many/log" || fail "expired warning"
[ "$(grep -c '^| `' "${TMP}/many/report.md")" = "200" ] || fail "report not capped at 200 rows"
grep -q '^First 200 of 201 rows' "${TMP}/many/report.md" || fail "report cap note"

echo "all ioc-check checks passed"
