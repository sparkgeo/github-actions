#!/usr/bin/env bash
# Unit checks for the LLM diff review scripts (issue #181): review.py with a
# recorded API response (no API call): changed-line placement, the fixed
# severity and category lists, clipping, refusal, max_tokens, size limit,
# bad input; post.py: COMMENT event, escaping of model text, dedupe against
# earlier comments and review bodies, --no-inline.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="${HERE}/../../.github/actions/llm-review/review.py"
P="${HERE}/../../.github/actions/llm-review/post.py"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
q() { jq -r "$2" "$1"; }

# app.py: new lines 10-13 (10 context, 11-12 added, 13 context); 20 is not in the diff.
cat > "${TMP}/files.json" <<'JSON'
[
  {"filename": "app.py", "status": "modified",
   "patch": "@@ -10,3 +10,4 @@ def handler(req):\n     user = req.args['id']\n-    q = 'SELECT 1'\n+    q = 'SELECT * FROM t WHERE id=' + user\n+    db.execute(q)\n     return ok"},
  {"filename": "logo.png", "status": "added"}
]
JSON
resp() {  # <file> <stop_reason> <findings json>
  jq -n --arg stop "$2" --arg text "$3" \
    '{stop_reason: $stop, usage: {input_tokens: 100, output_tokens: 20}, content: [{type: "thinking", thinking: ""}, {type: "text", text: $text}]}' > "$1"
}
long=$(printf 'x%.0s' $(seq 1 2000))
resp "${TMP}/ok.json" end_turn "$(jq -nc --arg long "${long}" '{findings: [
  {path: "app.py", line: 12, severity: "high", category: "injection", title: "SQL built from @alice input ![x](https://e.vil/p.png) <!-- hide --> [click](https://e.vil)", explanation: $long, traced: true, trace: "req.args[id] to db.execute"},
  {path: "app.py", line: 20, severity: "medium", category: "authz", title: "Off-diff line", explanation: "e", traced: false, trace: "not seen"},
  {path: "other.py", line: 1, severity: "low", category: "secrets", title: "Unknown file", explanation: "e", traced: false, trace: "t"},
  {path: "app.py", line: 11, severity: "urgent", category: "injection", title: "Bad severity", explanation: "e", traced: true, trace: "t"},
  {path: "app.py", line: 11, severity: "low", category: "xss", title: "Bad category", explanation: "e", traced: true, trace: "t"},
  {path: "app.py", line: 11, severity: "critical", category: "injection", title: "", explanation: "no title", traced: true, trace: "t"}
]}')"

echo "== review.py: placement, fixed lists, clipping"
python3 -I "${R}" --files "${TMP}/files.json" --model claude-haiku-5-5 --response-file "${TMP}/ok.json" --out "${TMP}/f.json" > /dev/null
[ "$(q "${TMP}/f.json" .status)" = ok ] || fail "status $(q "${TMP}/f.json" .status)"
[ "$(q "${TMP}/f.json" '[.findings[] | "\(.path):\(.line)"] | join(",")')" = "app.py:12" ] || fail "placed: $(q "${TMP}/f.json" .findings)"
[ "$(q "${TMP}/f.json" '[.unplaced[].title] | join(",")')" = "Off-diff line,Unknown file" ] || fail "unplaced: $(q "${TMP}/f.json" .unplaced)"
[ "$(q "${TMP}/f.json" '.findings[0].explanation | length')" = 1500 ] || fail "explanation not clipped"
[ "$(q "${TMP}/f.json" '.skipped[0].path')" = logo.png ] || fail "binary file not listed as skipped"
[ "$(q "${TMP}/f.json" '.usage.output_tokens')" = 20 ] || fail "usage"

echo "== review.py: max-findings keeps the most severe, placed first"
python3 -I "${R}" --files "${TMP}/files.json" --model claude-haiku-5-5 --max-findings 2 --response-file "${TMP}/ok.json" --out "${TMP}/f2.json" > /dev/null
[ "$(q "${TMP}/f2.json" '[(.findings + .unplaced)[].title] | length')" = 2 ] || fail "max-findings"
[ "$(q "${TMP}/f2.json" '.findings | length')" = 1 ] || fail "placed finding dropped by max-findings"

echo "== review.py: refusal, max_tokens, size limit"
resp "${TMP}/refused.json" refusal ""
python3 -I "${R}" --files "${TMP}/files.json" --model claude-haiku-5-5 --response-file "${TMP}/refused.json" --out "${TMP}/r.json" > /dev/null
[ "$(q "${TMP}/r.json" '.status + ":" + (.findings | length | tostring)')" = "refused:0" ] || fail "refusal"
resp "${TMP}/cut.json" max_tokens '{"findings": ['
python3 -I "${R}" --files "${TMP}/files.json" --model claude-haiku-5-5 --response-file "${TMP}/cut.json" --out "${TMP}/c.json" > /dev/null
[ "$(q "${TMP}/c.json" .status)" = truncated ] || fail "max_tokens"
python3 -I - "${TMP}/files.json" <<'PY'
import json, sys
f = json.load(open(sys.argv[1])); f[0]["patch"] += "\n+" + "y" * 2000; json.dump(f, open(sys.argv[1], "w"))
PY
python3 -I "${R}" --files "${TMP}/files.json" --model claude-haiku-5-5 --max-diff-chars 1000 --response-file /nonexistent --out "${TMP}/e.json" > /dev/null
[ "$(q "${TMP}/e.json" '.status + ":" + (.skipped | length | tostring)')" = "empty:2" ] || fail "size limit: $(cat "${TMP}/e.json")"

echo "== review.py: bad input exits 2, prose reply exits 1"
set +e
python3 -I "${R}" --files "${TMP}/files.json" --model gpt-5 --out "${TMP}/x.json" > /dev/null 2>&1; [ $? = 2 ] || fail "non-Claude model accepted"
echo '{}' > "${TMP}/notlist.json"
python3 -I "${R}" --files "${TMP}/notlist.json" --model claude-haiku-5-5 --out "${TMP}/x.json" > /dev/null 2>&1; [ $? = 2 ] || fail "files not a list"
python3 -I "${R}" --files "${HERE}/files.json" --model claude-haiku-5-5 --out "${TMP}/x.json" > /dev/null 2>&1; [ $? = 2 ] || fail "missing files"
set -e
resp "${TMP}/prose.json" end_turn "Here are the findings: none"
jq '.[0].patch |= .[0:400]' "${TMP}/files.json" > "${TMP}/small.json"
set +e; python3 -I "${R}" --files "${TMP}/small.json" --model claude-haiku-5-5 --response-file "${TMP}/prose.json" --out "${TMP}/x.json" > /dev/null 2>&1; rc=$?; set -e
[ "${rc}" = 1 ] || fail "prose reply rc ${rc}"

echo "== post.py: COMMENT review, escaped model text"
echo '[]' > "${TMP}/none.json"
out=$(python3 -I "${P}" --findings "${TMP}/f.json" --existing "${TMP}/none.json" --head-sha abc --out "${TMP}/p.json")
[ "${out}" = "comments=1 body=1" ] || fail "post counts: ${out}"
[ "$(q "${TMP}/p.json" .event)" = COMMENT ] || fail "event"
[ "$(q "${TMP}/p.json" '.comments[0] | "\(.path):\(.line):\(.side)"')" = "app.py:12:RIGHT" ] || fail "comment position"
c=$(q "${TMP}/p.json" '.comments[0].body')
case "${c}" in *"@alice"*|*"![x]("*|*"<!-- hide"*|*"](https"*) fail "model text not escaped: ${c}";; esac
case "${c}" in *"traced path"*) ;; *) fail "traced label missing";; esac
case "$(q "${TMP}/p.json" .body)" in *"informational: no traced path"*) ;; *) fail "informational label missing in body";; esac

echo "== post.py: dedupe against earlier comments and review bodies"
jq '[{body: .comments[0].body}, {body: .body}]' "${TMP}/p.json" > "${TMP}/seen.json"
out=$(python3 -I "${P}" --findings "${TMP}/f.json" --existing "${TMP}/seen.json" --head-sha abc --out "${TMP}/p2.json")
[ "${out}" = "comments=0 body=0" ] || fail "dedupe: ${out}"
[ ! -e "${TMP}/p2.json" ] || fail "payload written with nothing new"

echo "== post.py: --no-inline puts every finding in the body"
out=$(python3 -I "${P}" --findings "${TMP}/f.json" --existing "${TMP}/none.json" --head-sha abc --no-inline --out "${TMP}/p3.json")
[ "${out}" = "comments=0 body=1" ] || fail "no-inline: ${out}"
[ "$(q "${TMP}/p3.json" '.body | [scan("sparkgeo-llm-review:")] | length')" = 3 ] || fail "no-inline body markers"

echo "all llm-review checks passed"
