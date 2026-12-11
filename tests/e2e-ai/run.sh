#!/usr/bin/env bash
# e2e-ai composite (issue #182): report.py over a recorded Playwright JSON
# report and tenant-isolation results, its scrub of secrets from the
# artefact (zipped traces included), mock_anthropic.py's answers to the
# requests Stagehand makes, and issue.sh against the fake gh of
# tests/dast-scheduled. sandbox.sh needs sudo and iptables: ci-ai.yml tests
# it on the runner, and runs the workflow end to end.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="${HERE}/../../.github/actions/e2e-ai"
WORK="$(mktemp -d)"
MOCK_PID=""
trap '[ -z "${MOCK_PID}" ] || kill "${MOCK_PID}" 2> /dev/null; rm -rf "${WORK}"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (expected $3, got $2)"; fail=1; fi; }

# report.py tests
mkdir -p "${WORK}/results"
cat > "${WORK}/results/tenant-isolation.jsonl" <<'JSONL'
{"test": "t1", "retry": 0, "url": "http://127.0.0.1:4173/notes/zz", "status": 200, "found": true, "shown": true}
{"test": "t1", "retry": 1, "url": "http://127.0.0.1:4173/notes/aa", "status": 200, "found": true, "shown": true}
{"test": "t2", "url": "http://127.0.0.1:4173/notes/bb", "status": 404, "found": false, "shown": true}
{"test": "t3", "url": "http://127.0.0.1:4173/notes/cc", "status": 404, "found": false, "shown": false}
{"test": "t4", "url": "http://127.0.0.1:4173/notes/dd", "status": 200, "found": false, "shown": true}
not json
JSONL
python3 -I "${DIR}/report.py" tests --report "${HERE}/fixtures/report.json" --results "${WORK}/results" --out "${WORK}/out" \
  --projects "ai tenant-isolation" > "${WORK}/res" 2> "${WORK}/err"
check "counts leave out a setup project that passed" "$(tr '\n' ' ' < "${WORK}/res")" \
  "total=4 passed=1 flaky=1 failed=1 skipped=1 cross-tenant=1 cross-tenant-informational=2 "
check "a test that passed on its retry is a warning" \
  "$(grep -c '^::warning title=e2e-ai::\[ai\] a note added through the form is listed passed only on its retry' "${WORK}/err")" "1"
check "a test that failed twice asks for a deterministic step, with its describe block" \
  "$(grep -c '^::error title=e2e-ai::\[ai\] checkout > pays with the saved card failed twice: replace the AI step' "${WORK}/err")" "1"
check "2xx with user 1's data found is confirmed; the model alone is informational; a retry's last attempt stands" \
  "$(jq -c '[.[] | [.url[-2:], .status, .confirmed]]' "${WORK}/out/tenant-findings.json")" '[["aa",200,true],["bb",404,false],["dd",200,false]]'
check "the summary lists the cross-tenant reads" "$(grep -c '^| `http://127.0.0.1:4173/notes/' "${WORK}/out/summary.md")" "3"

jq '(.. | objects | select(.projectName? == "setup")).status = "unexpected"' "${HERE}/fixtures/report.json" > "${WORK}/setup-failed.json"
python3 -I "${DIR}/report.py" tests --report "${WORK}/setup-failed.json" --results "${WORK}/none" --out "${WORK}/out2" \
  --projects "ai tenant-isolation" > "${WORK}/res" 2> "${WORK}/err"
check "a failed setup project counts as failed and says why" \
  "$(grep -o '^failed=.*' "${WORK}/res") $(grep -c '^::error title=e2e-ai::\[setup\] .* failed: the tests that depend on it did not run' "${WORK}/err")" "failed=2 1"
python3 -I "${DIR}/report.py" tests --report "${WORK}/missing.json" --results "${WORK}/results" --out "${WORK}/out3" \
  --projects "ai tenant-isolation" > "${WORK}/res" 2> "${WORK}/err"
check "without report.json the run is an error and the tenant results are still read" \
  "$(grep -c '^::error title=e2e-ai::Playwright wrote no JSON report' "${WORK}/err") $(grep '^failed=\|^cross-tenant=' "${WORK}/res" | tr '\n' ' ')" "1 failed=1 cross-tenant=1 "

# report.py sweep
echo '{"completed": true, "steps": 3, "message": "found a dead end"}' > "${WORK}/results/sweep.json"
check "sweep outputs" "$(python3 -I "${DIR}/report.py" sweep --results "${WORK}/results" --out "${WORK}/sweep" | tr '\n' ' ')" "completed=true steps=3 "
check "the sweep summary does not repeat the model's text" "$(grep -c 'dead end' "${WORK}/sweep/summary.md" || true)" "0"

# report.py scrub
mkdir -p "${WORK}/scrub/inference_summary" "${WORK}/auth"
secret='p"w/d+x&y'
secret2="pässwörd'quote"
echo '{"cookies":[{"name":"sid","value":"session-token-123456"},{"name":"lang","value":"en"}],"origins":[]}' > "${WORK}/auth/user1.json"
python3 -I - "${WORK}/scrub" "${secret}" "${secret2}" <<'PY'
import json, sys, urllib.parse, zipfile
d, s, s2 = sys.argv[1], sys.argv[2], sys.argv[3]
open(f"{d}/inference_summary/act.json", "w").write(json.dumps({"sent": f"password {s} key mock-key-not-a-secret"}))
open(f"{d}/other.json", "w", encoding="utf-8").write(json.dumps({"a": s2}) + json.dumps({"b": s2}, ensure_ascii=False) + urllib.parse.quote(s2))
open(f"{d}/cookies.txt", "w").write("Cookie: sid=session-token-123456; lang=en")
open(f"{d}/report.json", "w").write(f"url {urllib.parse.quote(s, safe='')} and {urllib.parse.quote_plus(s)}")
with zipfile.ZipFile(f"{d}/trace.zip", "w") as z:
    z.writestr("trace.trace", json.dumps({"fill": s}))
    z.writestr("resources/page.html", "<input value='p&quot;w/d+x&amp;y'>")
PY
E2E_AI_REDACT="${secret}"$'\n'"${secret2}"$'\nmock-key-not-a-secret' python3 -I "${DIR}/report.py" scrub --dir "${WORK}/scrub" \
  --storage-state "${WORK}/auth" 2> "${WORK}/err"
check "no form of a password, the key or the session cookie is left, in plain files or zipped traces" \
  "$(python3 -I - "${WORK}/scrub" <<'PY'
import pathlib, sys, zipfile
hits = 0
for p in pathlib.Path(sys.argv[1]).rglob("*"):
    if not p.is_file():
        continue
    blobs = [zipfile.ZipFile(p).read(n) for n in zipfile.ZipFile(p).namelist()] if zipfile.is_zipfile(p) else [p.read_bytes()]
    hits += sum(any(f in b for f in (b'p\\"w/d', b"p%22w", b"p&quot;w", b'p"w/d', b"mock-key-not-a-secret", b"p\\u00e4ss",
                                     "pässwörd".encode(), b"p%C3%A4ss", b"session-token-123456")) for b in blobs)
print(hits)
PY
)" "0"
check "the scrub says how many copies it removed" "$(grep -c '::warning title=e2e-ai::removed 10 copies' "${WORK}/err")" "1"
check "a short storage-state value is not a secret" "$(grep -c 'lang=en' "${WORK}/scrub/cookies.txt")" "1"
check "a scrubbed trace is still a zip with its members" "$(python3 -I -c 'import sys, zipfile; print(len(zipfile.ZipFile(sys.argv[1]).namelist()))' "${WORK}/scrub/trace.zip")" "2"

# mock_anthropic.py
port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
MOCK_LOG="${WORK}/mock.log" python3 -I "${HERE}/mock_anthropic.py" --port "${port}" &
MOCK_PID=$!
for _ in $(seq 50); do curl -sf "http://127.0.0.1:${port}/health" > /dev/null && break; sleep 0.1; done
ask() { curl -sf "http://127.0.0.1:${port}/v1/messages" -H 'content-type: application/json' -d "$1"; }
tree='Accessibility Tree: \n[0-1] RootWebArea: My notes\n  [0-4] heading: Notes of ci-user\n  [0-7] textbox: Title\n  [0-8] button: Add note\n  [0-9] link: About\n'
schema_act='{"type":"object","properties":{"action":{"anyOf":[{"type":"object"},{"type":"null"}]},"twoStep":{"type":"boolean"}}}'
check "act clicks the element named in quotes" \
  "$(ask "{\"messages\":[{\"role\":\"user\",\"content\":\"instruction: Find the most relevant element ... action: click the \\\"Add note\\\" button.\\n${tree}\"}],\"output_config\":{\"format\":{\"type\":\"json_schema\",\"schema\":${schema_act}}}}" | jq -r '.content[0].text | fromjson | "\(.action.elementId) \(.action.method)"')" "0-8 click"
check "act returns null when nothing matches" \
  "$(ask "{\"messages\":[{\"role\":\"user\",\"content\":\"instruction: click the \\\"Delete account\\\" button\\n${tree}\"}],\"output_config\":{\"format\":{\"type\":\"json_schema\",\"schema\":${schema_act}}}}" | jq -r '.content[0].text | fromjson | .action')" "null"
extract() {
  ask "{\"messages\":[{\"role\":\"user\",\"content\":\"Instruction: $1\\nDOM: [0-4] heading: Notes of ci-user\"}],\"output_config\":{\"format\":{\"type\":\"json_schema\",\"schema\":{\"type\":\"object\",\"properties\":{\"shown\":{\"type\":\"boolean\"}}}}}}" | jq -c '.content[0].text | fromjson'
}
check "extract: a boolean is whether the quoted text is on the page" \
  "$(extract 'Does the heading say \"Notes of ci-user\"?') $(extract 'Is \"Tenant check 1\" shown?')" '{"shown":true} {"shown":false}'
check "agent: ariaTree first, then done" \
  "$(ask '{"messages":[{"role":"user","content":"Try to break it"}],"tools":[{"name":"ariaTree","input_schema":{"type":"object","properties":{}}},{"name":"done","input_schema":{"type":"object","properties":{"reasoning":{"type":"string"},"taskComplete":{"type":"boolean"}},"required":["reasoning","taskComplete"]}}]}' | jq -r '.content[0].name') $(ask '{"messages":[{"role":"user","content":"go"},{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"ariaTree","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"tree"}]}],"tools":[{"name":"ariaTree","input_schema":{"type":"object"}},{"name":"done","input_schema":{"type":"object","properties":{"taskComplete":{"type":"boolean"}}}}]}' | jq -c '.content[0] | [.name, .input]')" \
  'ariaTree ["done",{"taskComplete":true}]'
check "the mock logs each request" "$(wc -l < "${WORK}/mock.log" | tr -d ' ')" "6"

# issue.sh
export PATH="${HERE}/../dast-scheduled/fake-gh:${PATH}" FAKE_GH_STATE="${WORK}/state.json" FAKE_GH_LOG="${WORK}/log"
export REPO=sparkgeo/example TARGET=https://app.staging.example.com/ RUN_URL=https://github.com/sparkgeo/example/actions/runs/1
echo '[]' > "${FAKE_GH_STATE}"; : > "${FAKE_GH_LOG}"
echo '[{"url": "https://app.staging.example.com/notes/bb", "status": 404, "confirmed": false}]' > "${WORK}/informational.json"
bash "${DIR}/issue.sh" "${WORK}/informational.json" > /dev/null
check "a model-only read opens an ai-informational issue" "$(grep '^create' "${FAKE_GH_LOG}")" \
  "create E2E tenant isolation: app.staging.example.com [e2e-tenant-isolation,ai-informational]"
: > "${FAKE_GH_LOG}"
bash "${DIR}/issue.sh" "${WORK}/out/tenant-findings.json" > /dev/null
check "a confirmed read moves the issue to security-finding, sla:critical, and comments" \
  "$(grep -o '^edit.*\|^comment 1' "${FAKE_GH_LOG}" | tr '\n' ' ')" \
  "edit 1 +[e2e-tenant-isolation,security-finding,sla:critical] -[ai-informational] comment 1 "
# shellcheck disable=SC2016 # literal backticks: a Markdown code span
check "the issue body keeps URLs in code spans" "$(jq -r '.[0].body' "${FAKE_GH_STATE}" | grep -c '^| `http://127.0.0.1:4173/notes/aa` | 200 |')" "1"
: > "${FAKE_GH_LOG}"
echo '[{"url": "https://app.staging.example.com/notes/ee", "status": 404, "confirmed": false}]' > "${WORK}/later.json"
bash "${DIR}/issue.sh" "${WORK}/later.json" > /dev/null
check "a later run without a confirmed read never downgrades a confirmed issue" \
  "$(grep -c '^edit' "${FAKE_GH_LOG}" || true) $(grep -c '^comment 1 No confirmed read' "${FAKE_GH_LOG}") $(jq -r '[.[0].labels[].name] | sort | join(",")' "${FAKE_GH_STATE}")" \
  "0 1 e2e-tenant-isolation,security-finding,sla:critical"
: > "${FAKE_GH_LOG}"
FAKE_GH_PRIVATE=false bash "${DIR}/issue.sh" "${WORK}/out/tenant-findings.json" > /dev/null 2>&1
check "no issue in a public repository" "$(grep -c '^create\|^edit' "${FAKE_GH_LOG}" || true)" "0"

exit "${fail}"
