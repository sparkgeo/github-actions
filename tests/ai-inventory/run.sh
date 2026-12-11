#!/usr/bin/env bash
# Checks check.py against a fixture repository: covered files, a file with no
# row, a file covered only by a retired row, a row with empty registry
# fields, an enum typo, and a stale row. Needs python3 and jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
CHECK="${ROOT}/.github/actions/ai-inventory/check.py"
PATTERNS="${ROOT}/policies/ai/agent-config-patterns.txt"
FIX="${HERE}/fixtures/repo"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <root> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${CHECK}" --root "$2" --patterns "${PATTERNS}" --output "${TMP}/$1.json" "${@:3}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
q() { jq -r "$2" "${TMP}/$1.json"; }

echo "== fixture repo: five errors, one warning"
run fx "${FIX}"
[ "${rc}" -eq 1 ] || fail "expected rc 1, got ${rc}: $(cat "${TMP}/fx.log")"
[ "$(q fx '.files | keys | join(",")')" = ".claude/agents/reviewer.md,.claude/settings.json,.cursor/rules.md,.github/workflows/gemini-triage.yml,.github/workflows/review-claude.yml,.mcp.json,AGENTS.md" ] || fail "matched files: $(q fx '.files | keys')"
[ "$(q fx '.files[".claude/agents/reviewer.md"] | join(",")')" = "Claude Code (developer)" ] || fail "** glob in a config path cell"
[ "$(q fx '.files[".mcp.json"] | join(",")')" = "Claude Code (developer)" ] || fail "multi-pattern cell"
[ "$(q fx '.files[".github/workflows/review-claude.yml"] | join(",")')" = "Claude review action" ] || fail "workflow row"
[ "$(q fx '.files[".cursor/rules.md"] | length')" = "0" ] || fail "uncovered file must have no owner"
grep -q '^::error title=ai-inventory::.cursor/rules.md: no inventory row covers it' "${TMP}/fx.log" || fail "uncovered error"
grep -q '^::error title=ai-inventory::.github/workflows/gemini-triage.yml: matched by a retired row (Gemini triage)' "${TMP}/fx.log" || fail "retired-row error"
grep -q '^::error file=docs/ai-agents.md,line=8,title=ai-inventory::docs/ai-agents.md:8: Codex: "owner" is empty' "${TMP}/fx.log" || fail "empty owner error: $(grep Codex "${TMP}/fx.log")"
grep -q 'Codex: "kill switch" is empty' "${TMP}/fx.log" || fail "empty kill switch error"
grep -q 'Old copilot: "risk tier" is "lowish", expected one of high, low, medium' "${TMP}/fx.log" || fail "enum error"
grep -q '^::warning title=ai-inventory::docs/ai-agents.md:9: Old copilot: config path matches no file (stale row?)' "${TMP}/fx.log" || fail "stale warning"
[ "$(q fx '.errors | length')" = "5" ] || fail "error count $(q fx '.errors | length'): $(q fx '.errors')"
[ "$(q fx '.warnings | length')" = "1" ] || fail "warning count"
grep -q '^## AI agent inventory: 7 configuration file(s), 5 row(s), 5 error(s), 1 warning(s)' "${TMP}/fx.summary" || fail "summary heading: $(head -1 "${TMP}/fx.summary")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^| `.cursor/rules.md` | \*\*none\*\* |' "${TMP}/fx.summary" || fail "summary marks the uncovered file"
# shellcheck disable=SC2016
grep -q '^| <name> | `<config path>` |' "${TMP}/fx.summary" || fail "row template in the summary"
# The printed template must parse into the 13 columns, so a pasted row lines up.
[ "$(grep '^| <name> |' "${TMP}/fx.summary" | python3 -Ic 'import re,sys; r=sys.stdin.read().strip()[1:-1]; print(len(re.split(r"(?<!\\)\|", r)))')" = "13" ] || fail "row template does not have 13 cells"
[ "$(grep '^error-count=' "${TMP}/fx.out" | cut -d= -f2)" = "5" ] || fail "error-count output"

echo "== extra patterns and excludes"
mkdir -p "${TMP}/extra/.claude" "${TMP}/extra/docs" "${TMP}/extra/node_modules/.claude" && echo '{}' > "${TMP}/extra/.claude/settings.json" && echo '{}' > "${TMP}/extra/node_modules/.claude/settings.json" && echo 'x' > "${TMP}/extra/bot.yaml"
cat > "${TMP}/extra/docs/ai-agents.md" <<'EOT'
| Name | Config path | Provider | Class | Risk tier | Lifecycle state | Credential | Permitted tools and data classes | Write access to production | Human approval required | Owner | Kill switch | DPA on file |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Claude | `.claude/settings.json` | Anthropic | on-behalf-of | low | active | API key: K | Read; public | no | yes | team-x | revoke K; team-x; drilled 2026-10-01 | yes |
| Bot | `bot.yaml` | self-hosted | guardian | low | proposed | OIDC | none | no | yes | team-x | stop the workflow; team-x; not yet drilled | n/a |
EOT
run extra "${TMP}/extra" --extra-patterns "bot.yaml"
[ "${rc}" -eq 0 ] || fail "extra rc ${rc}: $(cat "${TMP}/extra.log")"
[ "$(q extra '.files | keys | join(",")')" = ".claude/settings.json,bot.yaml" ] || fail "extra pattern matched and node_modules excluded: $(q extra '.files | keys')"

echo "== edge cases: escaped pipes, backticked enums, retired overlap, escaping, symlink loop, new patterns"
E="${TMP}/edge"
mkdir -p "${E}/docs" "${E}/.vscode" "${E}/.github/workflows" "${E}/sub"
echo '{}' > "${E}/.vscode/mcp.json"; echo x > "${E}/GEMINI.md"; echo x > "${E}/.github/workflows/claude-review.yaml"; echo x > "${E}/sub/[x].md"
ln -s .. "${E}/sub/loop"
cat > "${E}/docs/ai-agents.md" <<'EOT'
| Name | Config path | Provider | Class | Risk tier | Lifecycle state | Credential | Permitted tools and data classes | Write access to production | Human approval required | Owner | Kill switch | DPA on file |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Copilot MCP | `.vscode/mcp.json` | GitHub | `on-behalf-of` | `low` | `active` | seat | Read \| Grep; internal | `no` | `yes` | team-x | remove the seat; team-x; drilled 2026-10-01 | yes |
| Gemini | `GEMINI.md`, `sub/[x].md` | Google | on-behalf-of | low | active | API key: G | Read; public | no | yes | team-x | revoke G; team-x; drilled 2026-10-01 | yes |
| Old Gemini | `GEMINI.md` | Google | on-behalf-of | low | `retired` | API key: G0 | Read; public | no | yes | team-x | revoked 2026-01-01 | yes |
| Review 100% | `.github/workflows/claude-review.yaml` | Anthropic | guardian | lo%w | active | API key: R | Read; internal | no | yes | team-x | revoke R; team-x; drilled 2026-10-01 | yes |
EOT
run edge "${E}" --extra-patterns 'sub/[x].md'
[ "${rc}" -eq 1 ] || fail "edge rc ${rc}: $(cat "${TMP}/edge.log")"
[ "$(q edge '.files | keys | join(",")')" = ".github/workflows/claude-review.yaml,.vscode/mcp.json,GEMINI.md,sub/[x].md" ] || fail "edge files (yaml, .vscode/mcp.json, GEMINI.md, literal [x], no loop): $(q edge '.files | keys')"
[ "$(q edge '.rows[0]["owner"]')" = "team-x" ] || fail "escaped pipe shifted the columns: $(q edge '.rows[0]')"
[ "$(q edge '.rows[0]["permitted tools and data classes"]')" = "Read | Grep; internal" ] || fail "escaped pipe kept as a literal pipe"
[ "$(q edge '.files["sub/[x].md"] | join(",")')" = "Gemini" ] || fail "[ is literal in both the pattern list and the row"
grep -q '^::error title=ai-inventory::GEMINI.md: matched by a retired row (Old Gemini)' "${TMP}/edge.log" || fail "retired row overlapping an active row"
grep -q '"risk tier" is "lo%25w"' "${TMP}/edge.log" || fail "percent escaped in the annotation"
[ "$(q edge '.errors | length')" = "2" ] || fail "edge errors (backticked enums must pass): $(q edge '.errors')"

echo "== glob forms, cell separators, two rows on one file, custom inventory path"
G="${TMP}/globs"
mkdir -p "${G}/docs/a" "${G}/pkg" "${G}/inv"
for f in docs/x.md docs/a/b.md CLAUDE.md pkg/CLAUDE.md ab.json abc.json one.cfg two.cfg; do echo x > "${G}/${f}"; done
cat > "${G}/inv/agents.md" <<'EOT'
| **Name** | **Config path** | Provider | Class | Risk tier | Lifecycle state | Credential | Permitted tools and data classes | Write access to production | Human approval required | Owner | Kill switch | DPA on file |
|:---|---|---|---|---|---|---|---|---|---|---|---|---|
| Flat | `./docs/*.md` | X | guardian | low | active | OIDC | none | no | yes | team-x | stop; team-x; drilled 2026-10-01 | n/a |
| Deep | `**/CLAUDE.md`; `a?.json` | X | guardian | low | active | OIDC | none | no | yes | team-x | stop; team-x; drilled 2026-10-01 | n/a |
| Pair | `one.cfg`, `two.cfg`, `CLAUDE.md` | X | guardian | low | active | OIDC | none | no | yes | team-x | stop; team-x; drilled 2026-10-01 | n/a |
| Short | `docs/a/b.md` | X | guardian | low | active | OIDC |
EOT
run globs "${G}" --inventory inv/agents.md --extra-patterns 'docs/**,**/CLAUDE.md,a*.json,*.cfg'
[ "$(q globs '.files["docs/x.md"] | join(",")')" = "Flat" ] || fail "* within a segment"
[ "$(q globs '.files["docs/a/b.md"] | join(",")')" = "Short" ] || fail "* must not cross /: $(q globs '.files["docs/a/b.md"]')"
[ "$(q globs '.files["pkg/CLAUDE.md"] | join(",")')" = "Deep" ] || fail "**/ at depth"
[ "$(q globs '.files["CLAUDE.md"] | join(",")')" = "Deep,Pair" ] || fail "**/ at the root and two active rows on one file"
[ "$(q globs '.files["ab.json"] | join(",")')" = "Deep" ] || fail "? matches one character and ; separates globs"
[ "$(q globs '.files["abc.json"] | length')" = "0" ] || fail "? must not match two characters"
[ "$(q globs '.files["two.cfg"] | join(",")')" = "Pair" ] || fail ", separates globs"
grep -q 'inv/agents.md:6: Short: "owner" is empty' "${TMP}/globs.log" || fail "short row padded, custom inventory path in the message"
[ "$(grep -c '^::error' "${TMP}/globs.log")" = "3" ] || fail "globs errors: $(grep '^::error' "${TMP}/globs.log")"
[ "$(grep '^file-count=' "${TMP}/globs.out" | cut -d= -f2)|$(grep '^row-count=' "${TMP}/globs.out" | cut -d= -f2)" = "8|4" ] || fail "file-count and row-count outputs: $(cat "${TMP}/globs.out")"
echo '| Name | Config path |' > "${G}/inv/bad.md"; printf '|---|---|\n' >> "${G}/inv/bad.md"
# shellcheck disable=SC2016  # literal markdown backticks
{ head -2 "${G}/inv/agents.md"; echo '| Everything | `**/*` | X | guardian | low | proposed | OIDC | none | no | yes | team-x | stop; team-x; drilled 2026-10-01 | n/a |'; } > "${G}/inv/broad.md"
run broad "${G}" --inventory inv/broad.md
{ head -2 "${G}/inv/agents.md"; printf '%s\n' '| Placeholder | one.cfg | X | guardian | low | proposed | OIDC | none | no | yes | <team-x or user@sparkgeo.com> | n/a | n/a |'; } > "${G}/inv/ph.md"
run ph "${G}" --inventory inv/ph.md
grep -q 'Placeholder: "owner" is empty' "${TMP}/ph.log" || fail "template placeholder owner must count as empty"
grep -q 'Placeholder: "kill switch" is empty' "${TMP}/ph.log" || fail "n/a kill switch must count as empty"
grep -q 'inv/broad.md:3: Everything: "config path" \*\*/\* covers every file' "${TMP}/broad.log" || fail "catch-all row error: $(grep '^::error' "${TMP}/broad.log")"
run badcols "${G}" --inventory inv/bad.md
grep -q 'inventory table is missing the column(s): provider, class' "${TMP}/badcols.log" || fail "missing columns error"

echo "== missing pattern list is exit 2"
set +e; python3 -I "${CHECK}" --root "${E}" --patterns "${TMP}/nope.txt" > "${TMP}/nopat.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 2 ] || fail "missing pattern list rc ${rc}"
grep -q '^::error title=ai-inventory::pattern list .*nope.txt does not exist' "${TMP}/nopat.log" || fail "missing pattern list message"
printf '# comments only\n' > "${TMP}/empty.txt"
set +e; python3 -I "${CHECK}" --root "${E}" --patterns "${TMP}/empty.txt" > "${TMP}/emptypat.log" 2>&1; rc=$?; set -e
[ "${rc}" -eq 2 ] || fail "empty pattern list rc ${rc}"

echo "== this repository: the deepteam (#106), llm-review (#181), pyrit (#107), strix (#188) and e2e-ai (#182) workflows and their rows, passes"
run self "${ROOT}" --exclude ".git,node_modules,tests"
[ "${rc}" -eq 0 ] || fail "self rc ${rc}: $(cat "${TMP}/self.log")"
[ "$(q self '.files | keys | join(",")')" = ".github/workflows/dast-strix.yml,.github/workflows/e2e-ai-playwright.yml,.github/workflows/llm-redteam-pyrit.yml,.github/workflows/llm-test-deepteam.yml,.github/workflows/sast-llm-review.yml" ] || fail "this repo's agent config (tests excluded): $(q self '.files | keys')"
[ "$(q self '.rows | length')" = "5" ] || fail "inventory rows: $(q self '.rows | length'), want 5"

echo "== missing inventory or table is an error"
mkdir -p "${TMP}/none/.claude" && echo '{}' > "${TMP}/none/.claude/settings.json"
run none "${TMP}/none"
[ "${rc}" -eq 1 ] || fail "missing inventory must fail"
grep -q 'inventory .*docs/ai-agents.md does not exist' "${TMP}/none.log" || fail "missing inventory message"
mkdir -p "${TMP}/none/docs" && echo '| Name | Path |' > "${TMP}/none/docs/ai-agents.md"
run notable "${TMP}/none"
[ "${rc}" -eq 1 ] || fail "no-table rc ${rc}"
grep -q 'has no table with a "Config path" column' "${TMP}/notable.log" || fail "no-table error"

echo "all ai-inventory checks passed"
