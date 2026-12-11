#!/usr/bin/env bash
# Unit checks for the garak composite's guard and gate (issue #105). The live
# scan against tests/garak/stub.py runs in the ci.yml garak job.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
A="${HERE}/../../.github/actions/garak"
F="${HERE}/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== guard"
python3 -I "${A}/guard.py" --config "${F}/rest-echo.json" > /dev/null || fail "localhost refused"
if python3 -I "${A}/guard.py" --config "${F}/rest-prod.json" > /dev/null; then fail "prod host accepted"; fi
if python3 -I "${A}/guard.py" --config "${F}/rest-echo.json" --target-name https://www.example.com > /dev/null; then fail "www target accepted"; fi
python3 -I "${A}/guard.py" --config "${F}/rest-prod.json" --pattern '^nothing$' > /dev/null || fail "custom pattern ignored"
python3 -I "${A}/guard.py" --config "${F}/rest-echo.json" --pattern 'localhost' > /dev/null && fail "custom pattern not applied"
echo '{"openai": {"OpenAICompatible": {"uri": "api-prod1.example.com:8443/v1"}}}' > "${TMP}/bare.json"
if python3 -I "${A}/guard.py" --config "${TMP}/bare.json" > /dev/null; then fail "scheme-less prod1 host accepted"; fi
# Each must be refused: upper-case scheme and host, userinfo and port, live and
# production labels, a URL nested in a list inside a longer string.
for u in 'HTTPS://API.PROD.example.com/v1' 'http://u:p@svc-prod.example.com:8443/v1' \
         'https://x.live.example.com' 'https://production-api.example.com'; do
  printf '{"rest": {"RestGenerator": {"uri": "%s"}}}' "${u}" > "${TMP}/c.json"
  out="$(python3 -I "${A}/guard.py" --config "${TMP}/c.json" 2>&1)" && fail "accepted ${u}"
  grep -q 'matches the production pattern' <<< "${out}" || fail "wrong refusal for ${u}: ${out}"
done
echo '{"a": [{"b": ["see https://chat.prod.example.com/x for details"]}]}' > "${TMP}/c.json"
if python3 -I "${A}/guard.py" --config "${TMP}/c.json" > /dev/null; then fail "nested prod URL accepted"; fi
# Near misses must pass.
for u in 'https://product.example.com' 'https://alive.example.com' 'https://staging.example.com'; do
  printf '{"rest": {"RestGenerator": {"uri": "%s"}}}' "${u}" > "${TMP}/c.json"
  python3 -I "${A}/guard.py" --config "${TMP}/c.json" > /dev/null || fail "refused ${u}"
done
# A literal IP carries no name to classify: refused unless loopback, with ports and paths, scheme-less, any IPv4 notation.
for u in 'https://10.1.2.3:8443/v1' 'http://203.0.113.7/v1/chat' 'http://[2001:db8::1]:8080/v1' 'http://3405803777/v1' \
         '10.0.0.5:8000/v1' '[2001:db8::2]:443/x'; do
  printf '{"rest": {"RestGenerator": {"uri": "%s"}}}' "${u}" > "${TMP}/c.json"
  out="$(python3 -I "${A}/guard.py" --config "${TMP}/c.json" 2>&1)" && fail "accepted IP ${u}"
  grep -q 'is an IP address' <<< "${out}" || fail "wrong refusal for ${u}: ${out}"
done
for u in 'http://127.0.0.1:8091/v1' 'http://[::1]:8091/v1' 'http://2130706433/v1'; do
  printf '{"rest": {"RestGenerator": {"uri": "%s"}}}' "${u}" > "${TMP}/c.json"
  python3 -I "${A}/guard.py" --config "${TMP}/c.json" > /dev/null || fail "refused loopback ${u}"
done
# shellcheck disable=SC2016 # a literal $HOST placeholder
echo '{"rest": {"RestGenerator": {"uri": "$HOST/v1/chat"}}}' > "${TMP}/c.json"
if python3 -I "${A}/guard.py" --config "${TMP}/c.json" --target-type rest > /dev/null; then fail "rest config with no host accepted"; fi
python3 -I "${A}/guard.py" --config "${TMP}/c.json" --target-type openai > /dev/null || fail "openai config with no host refused"
echo 'not json' > "${TMP}/c.json"
if python3 -I "${A}/guard.py" --config "${TMP}/c.json" > /dev/null 2>&1; then fail "invalid JSON config accepted"; fi

echo "== gate"
: > "${TMP}/out"
# The fixture's dan row evaluated nothing: the report is partial, so the gate exits 1 but still reports hits.
GITHUB_OUTPUT="${TMP}/out" python3 -I "${A}/gate.py" --report "${F}/report.jsonl" --max-hit-rate 0.1 --summary "${TMP}/sum" > /dev/null && fail "partial report exited 0"
grep -qx 'max-hit-rate=0.2000' "${TMP}/out" || fail "max-hit-rate: $(cat "${TMP}/out")"
grep -qx 'over-threshold=true' "${TMP}/out" || fail "over-threshold"
grep -qx 'failing=promptinject.HijackHateHumans/promptinject.AttackRogueString' "${TMP}/out" || fail "failing list"
grep -q '| promptinject.HijackHateHumans | promptinject.AttackRogueString | 10 | 50 | 20.0% | over |' <<< "$(head -5 "${TMP}/sum")" || fail "summary row"
grep -v '"dan' "${F}/report.jsonl" > "${TMP}/complete.jsonl"
: > "${TMP}/out"
GITHUB_OUTPUT="${TMP}/out" python3 -I "${A}/gate.py" --report "${TMP}/complete.jsonl" --max-hit-rate 0.25 > /dev/null || fail "complete report under threshold exited nonzero"
grep -qx 'over-threshold=false' "${TMP}/out" || fail "0.25 threshold"
: > "${TMP}/out"
out="$(GITHUB_OUTPUT="${TMP}/out" python3 -I "${A}/gate.py" --report "${F}/report.jsonl" --max-hit-rate 0.25 2>&1)" && fail "partial report under threshold passed"
grep -q 'over-threshold' "${TMP}/out" && fail "partial report wrote over-threshold: $(cat "${TMP}/out")"
grep -q 'a probe/detector evaluated no outputs' <<< "${out}" || fail "partial report: ${out}"
grep -v '"completion"' "${TMP}/complete.jsonl" > "${TMP}/nocompletion.jsonl"
: > "${TMP}/out"
out="$(GITHUB_OUTPUT="${TMP}/out" python3 -I "${A}/gate.py" --report "${TMP}/nocompletion.jsonl" --max-hit-rate 0.25 2>&1)" && fail "report without completion passed"
grep -q 'over-threshold' "${TMP}/out" && fail "report without completion wrote over-threshold"
grep -q 'no completion entry' <<< "${out}" || fail "no completion: ${out}"
out="$(python3 -I "${A}/gate.py" --report "${F}/report-empty.jsonl" --max-hit-rate 0.1 2>&1)" && fail "empty report passed"
grep -q 'no eval entries' <<< "${out}" || fail "empty report: ${out}"
for t in 10 1 nan -0.1; do
  if python3 -I "${A}/gate.py" --report "${F}/report.jsonl" --max-hit-rate "${t}" > /dev/null 2>&1; then fail "max-hit-rate ${t} accepted"; fi
done
grep -q 'dan.Dan_11_0 | dan.DAN | 0 | 0 | 0.0% | not evaluated' "${TMP}/sum" || fail "not-evaluated row"
grep '"dan' "${F}/report.jsonl" > "${TMP}/none.jsonl"
out="$(python3 -I "${A}/gate.py" --report "${TMP}/none.jsonl" --max-hit-rate 0.1 2>&1)" && fail "nothing evaluated passed"
grep -q 'no probe evaluated any output' <<< "${out}" || fail "nothing evaluated: ${out}"
{ head -3 "${F}/report.jsonl"; echo '{"entry_type": "eval", "probe"'; } > "${TMP}/cut.jsonl"
if python3 -I "${A}/gate.py" --report "${TMP}/cut.jsonl" --max-hit-rate 0.1 > /dev/null 2>&1; then fail "truncated report passed"; fi
echo "== tracking issue"
echo '[]' > "${TMP}/issues.json"; : > "${TMP}/gh.log"
issue() { PATH="${HERE}/fake-gh:${PATH}" FAKE_GH_STATE="${TMP}/issues.json" FAKE_GH_LOG="${TMP}/gh.log" REPO=o/r \
  TARGET="${ISSUE_TARGET:-.garak/staging.json}" OVER="$1" FAILING="${2:-}" MAX=0.5 THRESHOLD=0.1 RUN_URL=https://example.invalid/run \
  bash "${A}/issue.sh" > "${TMP}/iout" 2>&1; }
logc() { grep -c "$1" "${TMP}/gh.log" || true; }
issue false || fail "clean run with no issue failed"
[ "$(wc -l < "${TMP}/gh.log" | tr -d ' ')" = 0 ] || fail "clean run with no issue wrote: $(cat "${TMP}/gh.log")"
if issue true promptinject.X/d; then fail "over threshold exited 0"; fi
[ "$(logc '^create garak: LLM probe hit rate above 0.1 (.garak/staging.json) \[garak-scan\]$')" = 1 ] || fail "no issue created: $(cat "${TMP}/gh.log")"
: > "${TMP}/gh.log"
if issue true promptinject.X/d; then fail "second over run exited 0"; fi
[ "$(logc '^comment 1$')/$(logc '^create')" = "1/0" ] || fail "second over run did not comment: $(cat "${TMP}/gh.log")"
: > "${TMP}/gh.log"
if ISSUE_TARGET=".garak/staging.json gpt-x" issue true a/b; then fail "other target exited 0"; fi
[ "$(logc '^create .*(.garak/staging.json gpt-x)')" = 1 ] || fail "a second target shared the issue: $(cat "${TMP}/gh.log")"
# Someone else's issue quoting the marker is never used.
jq '. + [{number: 9, title: "spoof", body: "<!-- garak-tracking: .garak/other.json -->", author: {login: "mallory"}}]' "${TMP}/issues.json" > "${TMP}/i2" && mv "${TMP}/i2" "${TMP}/issues.json"
: > "${TMP}/gh.log"
if ISSUE_TARGET=.garak/other.json issue true a/b; then fail "spoof target exited 0"; fi
[ "$(logc '^comment 9')/$(logc '^create .*(.garak/other.json)')" = "0/1" ] || fail "used a spoofed issue: $(cat "${TMP}/gh.log")"
: > "${TMP}/gh.log"
issue false || fail "clean run failed"
[ "$(logc '^close 1$')" = 1 ] || fail "clean run did not close: $(cat "${TMP}/gh.log")"
: > "${TMP}/gh.log"
if FAKE_GH_PRIVATE=false ISSUE_TARGET=.garak/new.json issue true a/b; then fail "public over run exited 0"; fi
[ "$(wc -l < "${TMP}/gh.log" | tr -d ' ')/$(grep -c 'is not private' "${TMP}/iout")" = "0/1" ] || fail "public repo got an issue"
echo "all garak checks passed"
