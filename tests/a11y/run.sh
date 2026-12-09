#!/usr/bin/env bash
# Checks the axe composite's report.py against recorded axe-core results: the
# summary counts, per-rule annotations, the HTML report, report-only mode and
# the gate, the page-count check, unreadable results, workflow-command and
# markdown escaping, nested targets, and serve.py's SPA fallback. The live axe
# run against tests/a11y/fixtures/site happens in the CI job (Chrome on the
# runner). Needs python3, jq and curl.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
REPORT="${ROOT}/.github/actions/axe/report.py"
RESULTS="${HERE}/fixtures/axe-results.json"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
runr() {  # <name> <results> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${REPORT}" --results "$2" --html "${TMP}/$1.html" --output "${TMP}/$1.json" "${@:3}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
run() { runr "$1" "${RESULTS}" "${@:2}"; }
out() { grep "^$2=" "${TMP}/$1.out" | cut -d= -f2; }

echo "== gate: three violations on one page fail the job, annotated as errors"
run gate --fail-on-violations --expected-pages 2
[ "${rc}" -eq 1 ] || fail "gate rc ${rc}: $(cat "${TMP}/gate.log")"
grep -q '^::error title=a11y image-alt (critical)::http://127.0.0.1:4173/index.html: Images must have alternative text: img$' "${TMP}/gate.log" || fail "annotation: $(grep image-alt "${TMP}/gate.log")"
[ "$(grep -c '^::error ' "${TMP}/gate.log")" = "3" ] || fail "three error annotations"
grep -q '^## Accessibility scan: 2 page(s), 3 violation(s) on 3 element(s) (1 critical, 2 serious)' "${TMP}/gate.summary" || fail "summary heading: $(head -1 "${TMP}/gate.summary")"
grep -q '^| http://127.0.0.1:4173/index.html | 3 | 3 | 1 |' "${TMP}/gate.summary" || fail "page row"
grep -q '^| http://127.0.0.1:4173/clean.html | 0 | 0 | 0 |' "${TMP}/gate.summary" || fail "clean page row"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^| http://127.0.0.1:4173/index.html | critical | \[`image-alt`\](https://dequeuniversity.com/rules/axe/4.13/image-alt) | 1 | Images must have alternative text |' "${TMP}/gate.summary" || fail "rule row"
[ "$(out gate violation-count)|$(out gate element-count)|$(out gate page-count)" = "3|3|2" ] || fail "outputs: $(cat "${TMP}/gate.out")"
grep -q '| &lt;html&gt; element must have a lang attribute |$' "${TMP}/gate.summary" || fail "summary cell escapes tags"
[ "$(jq -r '.by_impact.critical + .by_impact.serious' "${TMP}/gate.json")" = "3" ] || fail "by_impact"
grep -q '<h3 class="critical">image-alt (critical): Images must have alternative text</h3>' "${TMP}/gate.html" || fail "html report heading"
grep -q '&lt;img src=&quot;logo.png&quot;&gt;' "${TMP}/gate.html" || fail "html report escapes the offending markup"

echo "== report-only mode: same findings as warnings, exit 0"
run report
[ "${rc}" -eq 0 ] || fail "report-only rc ${rc}"
[ "$(grep -c '^::warning ' "${TMP}/report.log")" = "3" ] || fail "three warning annotations"
grep -q 'Report-only mode: violations do not fail the job.' "${TMP}/report.summary" || fail "report-only note"

echo "== clean results pass the gate"
jq '[.[1]]' "${RESULTS}" > "${TMP}/clean.json"
runr clean "${TMP}/clean.json" --fail-on-violations --expected-pages 1
[ "${rc}" -eq 0 ] || fail "clean rc ${rc}: $(cat "${TMP}/clean.log")"
grep -q '^## Accessibility scan: 1 page(s), 0 violation(s)$' "${TMP}/clean.log" || fail "clean summary"

echo "== a page axe did not return fails in both modes, and so do empty results"
runr short "${TMP}/clean.json" --expected-pages 2
[ "${rc}" -eq 1 ] || fail "short rc ${rc}"
grep -q '^::error title=a11y::axe returned 1 page result(s) for 2 URL(s)' "${TMP}/short.log" || fail "short message: $(cat "${TMP}/short.log")"
echo '[]' > "${TMP}/empty.json"
runr empty "${TMP}/empty.json" --fail-on-violations --expected-pages 1
[ "${rc}" -eq 1 ] || fail "empty rc ${rc}"

echo "== unreadable results fail in both modes"
runr missing "${TMP}/nope.json"
if [ "${rc}" -ne 1 ] || ! grep -q '^::error title=a11y::cannot read axe results' "${TMP}/missing.log"; then fail "missing: rc ${rc} $(cat "${TMP}/missing.log")"; fi
printf '{not json' > "${TMP}/bad.json"
runr bad "${TMP}/bad.json"
if [ "${rc}" -ne 1 ] || ! grep -q '^::error title=a11y::cannot read axe results' "${TMP}/bad.log"; then fail "bad json: rc ${rc}"; fi
echo '[1, 2]' > "${TMP}/shape.json"
runr shape "${TMP}/shape.json"
if [ "${rc}" -ne 1 ] || ! grep -q 'not a list of page results' "${TMP}/shape.log"; then fail "shape: rc ${rc}"; fi

echo "== page-derived text cannot start a workflow command; nested targets; unsafe links dropped"
jq '.[0].violations[1].help = "x\n::error::injected %" | .[0].violations[1].id = "a:b,c"
    | .[0].violations[1].nodes[0].target = [["iframe", "#inner img"]]
    | .[0].violations[1].helpUrl = "javascript:alert(1)" | .[0].url = "http://h/a|b"' "${RESULTS}" > "${TMP}/inj.json"
runr inj "${TMP}/inj.json"
[ "${rc}" -eq 0 ] || fail "inj rc ${rc}"
! grep -q '^::error::injected' "${TMP}/inj.log" || fail "a newline in help started a workflow command"
grep -q '^::warning title=a11y a%3Ab%2Cc (critical)::http://h/a|b: x%0A::error::injected %25: iframe >> #inner img$' "${TMP}/inj.log" || fail "escaped annotation: $(grep 'a%3A' "${TMP}/inj.log")"
# shellcheck disable=SC2016  # the backticks are literal markdown
grep -q '^| http://h/a\\|b | critical | `a:b,c` | 1 | x ::error::injected % |$' "${TMP}/inj.summary" || fail "summary cell: $(grep critical "${TMP}/inj.summary")"
! grep -q 'javascript:' "${TMP}/inj.html" || fail "javascript: link in the HTML report"

echo "== serve.py: SPA fallback for extensionless routes only; plain 404 otherwise"
PORT=48173
python3 -I "${ROOT}/.github/actions/axe/serve.py" "${HERE}/fixtures/site" "${PORT}" --spa-fallback > "${TMP}/serve.log" 2>&1 &
SERVER=$!
trap 'kill "${SERVER}" 2>/dev/null || true; rm -rf "${TMP:?}"' EXIT
for _ in $(seq 1 20); do curl -fs -o /dev/null "http://127.0.0.1:${PORT}/" && break; sleep 0.2; done
code() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}$1"; }
[ "$(code /login)" = "200" ] || fail "SPA route /login not served"
curl -s "http://127.0.0.1:${PORT}/login" | grep -q 'logo.png' || fail "/login is not index.html"
[ "$(code /nope.html)" = "404" ] || fail "missing file must stay 404"
[ "$(code /clean.html)" = "200" ] || fail "real file"
kill "${SERVER}"

echo "all a11y checks passed"
