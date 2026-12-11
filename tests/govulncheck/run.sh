#!/usr/bin/env bash
# Checks report.py against recorded govulncheck JSON output for the fixture
# module (one reachable advisory, one imported-not-called, two module-only),
# plus inline streams for the failure paths and odd trace shapes.
# Needs python3 and jq. The composite itself is exercised by the govulncheck
# job in ci.yml against the module vulnerable-module.sh writes at test time
# (tests/govulncheck/fixtures/vulnerable, never committed).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT="${HERE}/../../.github/actions/govulncheck/report.py"
FIX="${HERE}/fixtures/govulncheck.jsonl"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> [args]; sets rc; writes $TMP/<name>.{log,out,summary,json}
  local name="$1"; shift
  : > "${TMP}/${name}.out"
  set +e
  GITHUB_OUTPUT="${TMP}/${name}.out" GITHUB_STEP_SUMMARY="${TMP}/${name}.summary" \
    python3 -I "${REPORT}" --input "${FIX}" --output "${TMP}/${name}.json" "$@" > "${TMP}/${name}.log" 2>&1
  rc=$?
  set -e
}
q() { jq -r "$2" "${TMP}/$1.json"; }
output() { grep "^$2=" "${TMP}/$1.out" | cut -d= -f2-; }

echo "== the generated module matches the recorded stream"
bash "${HERE}/vulnerable-module.sh" "${TMP}/module"
grep -qx 'require golang.org/x/text v0.3.6' "${TMP}/module/go.mod" || fail "generated module must pin x/text v0.3.6"
[ "$(awk 'NR == 14 { print index($0, "language.MustParse") }' "${TMP}/module/main.go")" = "14" ] || fail "MustParse must sit on main.go:14, as in the recorded stream"

echo "== fail-on reachable: one reachable advisory fails the gate"
run gate --fail-on reachable --working-directory tests/govulncheck/fixtures/vulnerable
[ "${rc}" -eq 1 ] || fail "expected rc 1, got ${rc}: $(cat "${TMP}/gate.log")"
[ "$(q gate '.counts | "\(.reachable) \(.imported) \(.module)"')" = "1 1 2" ] || fail "counts $(q gate .counts)"
[ "$(q gate '.findings[0].id')" = "GO-2021-0113" ] && [ "$(q gate '.findings[0].level')" = "reachable" ] || fail "reachable first"
[ "$(q gate '.findings[0].calls[0] | "\(.caller) -> \(.vulnerable) \(.file):\(.line)"')" = "example.com/govulncheck-fixture.main -> golang.org/x/text/language.MustParse main.go:14" ] || fail "call site: $(q gate '.findings[0].calls')"
[ "$(q gate '.findings[0].fixed_version')" = "v0.3.7" ] || fail "fixed version"
[ "$(q gate '.findings[0].aliases | join(",")')" = "CVE-2021-38561,GHSA-ppp9-7jff-5vj2" ] || fail "aliases"
[ "$(q gate '.findings[] | select(.id == "GO-2022-1059") | "\(.level) \(.package)"')" = "imported golang.org/x/text/language" ] || fail "imported level keeps the package"
[ "$(q gate '[.findings[] | select(.level == "module") | .id] | join(",")')" = "GO-2026-5970,GO-2026-6629" ] || fail "module-only ids"
grep -q '^::error file=tests/govulncheck/fixtures/vulnerable/main.go,line=14,col=32,title=govulncheck GO-2021-0113::' "${TMP}/gate.log" || fail "inline error annotation: $(grep '::error' "${TMP}/gate.log")"
grep -q '^::notice title=govulncheck GO-2022-1059 (imported but not called)::' "${TMP}/gate.log" || fail "notice for the imported advisory"
! grep -q 'GO-2026-5970' <(grep -E '^::(error|notice)' "${TMP}/gate.log") || fail "module-only advisories must not annotate"
grep -q '^## govulncheck: 1 reachable, 1 imported but not called, 2 module-only' "${TMP}/gate.summary" || fail "summary heading: $(head -1 "${TMP}/gate.summary")"
grep -q '| \[GO-2021-0113\](https://pkg.go.dev/vuln/GO-2021-0113) CVE-2021-38561, GHSA-ppp9-7jff-5vj2 | \*\*reachable\*\* | golang.org/x/text | golang.org/x/text/language | v0.3.7 | example.com/govulncheck-fixture.main (main.go:14) |' "${TMP}/gate.summary" || fail "summary row: $(grep GO-2021-0113 "${TMP}/gate.summary")"
[ "$(output gate reachable-count)" = "1" ] && [ "$(output gate imported-count)" = "1" ] && [ "$(output gate module-count)" = "2" ] || fail "outputs: $(cat "${TMP}/gate.out")"

echo "== fail-on none: reported, job passes"
run advisory --fail-on none
[ "${rc}" -eq 0 ] || fail "expected rc 0, got ${rc}"
[ "$(output advisory reachable-count)" = "1" ] || fail "counts unchanged in advisory mode"

raw() {  # <name> <input file> [args]; like run, for an inline stream
  local name="$1" in="$2"; shift 2
  : > "${TMP}/${name}.out"
  set +e
  GITHUB_OUTPUT="${TMP}/${name}.out" GITHUB_STEP_SUMMARY="${TMP}/${name}.summary" \
    python3 -I "${REPORT}" --input "${in}" --output "${TMP}/${name}.json" "$@" > "${TMP}/${name}.log" 2>&1
  rc=$?
  set -e
}
CFG='{"config":{"scanner_name":"govulncheck","go_version":"go1.21.0"}}'

echo "== a stream with no config message (scan did not run) fails, empty or not"
: > "${TMP}/empty.jsonl"
raw empty "${TMP}/empty.jsonl"
[ "${rc}" -eq 2 ] || fail "empty stream rc ${rc}"
grep -q '^::error title=govulncheck::no govulncheck output' "${TMP}/empty.log" || fail "empty stream annotation: $(cat "${TMP}/empty.log")"
printf '%s\n' '{"progress":{"message":"Scanning your code..."}}' > "${TMP}/noconfig.jsonl"
raw noconfig "${TMP}/noconfig.jsonl"
[ "${rc}" -eq 2 ] || fail "no-config stream rc ${rc}"

echo "== a clean scan (config only) passes"
printf '%s\n' "${CFG}" > "${TMP}/clean.jsonl"
raw clean "${TMP}/clean.jsonl" --fail-on reachable
[ "${rc}" -eq 0 ] || fail "clean rc ${rc}"
grep -q '^## govulncheck: 0 reachable, 0 imported but not called, 0 module-only' "${TMP}/clean.summary" || fail "clean summary"
grep -qF "Standard library checked as \`go1.21.0\`" "${TMP}/clean.summary" || fail "stdlib version line"

echo "== a truncated stream and a bad --fail-on fail"
head -c 300 "${FIX}" > "${TMP}/cut.jsonl"
raw cut "${TMP}/cut.jsonl"
[ "${rc}" -ne 0 ] || fail "truncated stream passed"
raw bogus "${FIX}" --fail-on bogus
[ "${rc}" -eq 2 ] || fail "bad --fail-on rc ${rc}"

echo "== trace shapes: order, repeated calls, methods, dependency frames, escaping"
cat > "${TMP}/shapes.jsonl" <<EOF
${CFG}
{"osv":{"id":"GO-0000-0001","summary":"100% bad: a, b\\nnext","aliases":["CVE-0000-1"]}}
{"finding":{"osv":"GO-0000-0001","fixed_version":"v2.0.0","trace":[{"module":"example.com/lib","version":"v1.0.0","package":"example.com/lib/p","receiver":"*Client","function":"Do","position":{"filename":"p/c.go","line":3,"column":1}},{"module":"example.com/mid","package":"example.com/mid","function":"Wrap","position":{"filename":"/home/x/go/pkg/mod/mid.go","line":9,"column":2}},{"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":7,"column":5}}]}}
{"finding":{"osv":"GO-0000-0001","fixed_version":"v2.0.0","trace":[{"module":"example.com/lib","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-0000-0001","fixed_version":"v2.0.0","trace":[{"module":"example.com/lib","version":"v1.0.0","package":"example.com/lib/p","function":"Get","position":{"filename":"p/g.go","line":4,"column":1}},{"module":"example.com/app","package":"example.com/app","function":"run","position":{"filename":"run.go","line":12,"column":3}}]}}
{"finding":{"osv":"GO-0000-0002","trace":[]}}
EOF
raw shapes "${TMP}/shapes.jsonl" --fail-on reachable
[ "${rc}" -eq 1 ] || fail "shapes rc ${rc}: $(cat "${TMP}/shapes.log")"
! grep -q Traceback "${TMP}/shapes.log" || fail "traceback: $(cat "${TMP}/shapes.log")"
[ "$(q shapes '.findings[0] | "\(.id) \(.level) \(.calls | length)"')" = "GO-0000-0001 reachable 2" ] || fail "symbol before module stays reachable, two calls: $(q shapes .findings)"
[ "$(q shapes '.findings[0].calls[0] | "\(.vulnerable) <- \(.caller) \(.file):\(.line)"')" = "example.com/lib/p.Client.Do <- example.com/app.main main.go:7" ] || fail "method name and main-module caller: $(q shapes '.findings[0].calls[0]')"
[ "$(q shapes '.findings[] | select(.id == "GO-0000-0002") | "\(.level) \(.module)"')" = "module null" ] || fail "empty trace"
grep -q '^::error file=main.go,line=7,col=5,title=govulncheck GO-0000-0001::100%25 bad: a, b%0Anext (CVE-0000-1); ' "${TMP}/shapes.log" || fail "escaped annotation: $(grep '::error' "${TMP}/shapes.log")"

echo "all govulncheck checks passed"
