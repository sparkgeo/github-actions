# MCP server and skill scan

SecOps plan Step 26 (issue #103): MCP servers and skills are untrusted supply chain. They are **pinned by version and hash, scanned before registration and re-reviewed on update**, and taken only from a reviewed list. `mcp-scan.yml` is the PR gate; [`policies/ai/mcp-allowlist.json`](../policies/ai/mcp-allowlist.json) is the reviewed list; `.mcp-scan.lock` in each repository is the hash pin.

## Why

An MCP server delivers its tool descriptions straight into the model context. A malicious or compromised server can hide instructions in a description (tool poisoning), impersonate another server's tools (cross-origin escalation) or change a description after it was approved (rug pull). A skill file is the same thing in Markdown. The scan reads the repository's MCP configuration, connects to every declared server, records a hash of what it serves, and fails the PR when a server is not on the reviewed list, is not at its pinned version, or serves something other than what was reviewed.

## What runs

| Step | Tool | Egress |
|---|---|---|
| Pre-check | [`check.py --precheck`](../.github/actions/mcp-scan/check.py) reads the config files themselves | none |
| Inspect | `snyk-agent-scan inspect --json` (the former invariantlabs `mcp-scan`, 0.6.8, installed from the hash-locked [`requirements.txt`](../.github/actions/mcp-scan/requirements.txt)) over the config files | the declared servers only; descriptions stay on the runner |
| Check | [`check.py`](../.github/actions/mcp-scan/check.py): allowlist, lockfile, skill hashes, fail-on gate | none |
| Analyse (`local-only: false` only) | a second `inspect` with the skill folders, then [`analyze.py`](../.github/actions/mcp-scan/analyze.py), which sends that result to the analysis API as `scan --json` would; it starts no server, and `snyk-token` reaches only this step, so no MCP server process can read it | sends every tool, prompt and skill description to `api.snyk.io` for prompt-injection, untrusted-content, private-data and destructive-capability scoring |

`local-only` defaults to `true` because tool descriptions name internal systems. Turn it off per repository when the Snyk analysis is wanted and the descriptions may leave the runner; it then needs the `snyk-token` secret (the analysis API rejects requests without one, and the job fails early without it), and `fail-on` sets the band that fails the job (scores out of 1000: `low` 1, `medium` 300, `high` 600; empty means `high`). Setting `fail-on` while `local-only` is `true` only prints a warning.

The scanner passes `--dangerously-run-mcp-servers`: it **starts every stdio server it reads** (`npx`, `uvx`, `docker`, a repo script) to read its descriptions. The pre-check runs first and stops the job if any declared server is not on the allowlist at its pinned command line or URL, `env`, `cwd` and `headers`, so an unreviewed server never starts and cannot tamper with the checks that follow. A configuration file that is not plain JSON (comments, trailing commas) fails the pre-check rather than being skipped. Allowlisted servers do start, as the runner user with the workspace as working directory: never call the workflow from `pull_request_target` or in a job that holds secrets.

## Allowlist

One entry per reviewed server, keyed by the server name used in the configuration. A declared server must match an entry on every field:

```json
{
  "version": 1,
  "servers": [
    {
      "name": "filesystem",
      "source": "npm:@modelcontextprotocol/server-filesystem",
      "version": "2025.8.21",
      "server-version": "0.2.0",
      "command": "npx -y @modelcontextprotocol/server-filesystem@2025.8.21 /workspace",
      "hash": "sha256:…",
      "reviewed": "2026-10-14",
      "reviewer": "ms280690"
    },
    {
      "name": "github",
      "source": "https://api.githubcopilot.com/mcp/",
      "version": "2026-09",
      "url": "https://api.githubcopilot.com/mcp/",
      "hash": "sha256:…",
      "reviewed": "2026-10-14",
      "reviewer": "ms280690"
    }
  ],
  "skills": [
    {"path": ".claude/skills/deploy", "source": "this repository", "version": "1", "hash": "sha256:…", "reviewed": "2026-10-14", "reviewer": "ms280690"}
  ]
}
```

Rules, each an error:

- a declared server with no entry of that name (unknown server);
- a stdio server whose `command` plus `args`, shell-quoted (`shlex.join`, so `["a b"]` and `["a", "b"]` differ), differs from the pinned `command`, or a remote server whose `url` differs from the pinned `url`;
- a server whose `env`, `cwd` or `headers` differ from the entry's (both absent, or equal). An unpinned `env` can keep the approved command and still change what runs, for example `NODE_OPTIONS` or `npm_config_registry`. Pin header values as the config writes them, with `${VAR}` placeholders, never a token;
- a server that declares both `url` and `command`;
- an entry with no `version` (the package or release version); a server run through a package runner (`npx`, `uvx`, `pipx`, `bunx`, `pnpx`, `docker`, `pnpm dlx`, `yarn dlx`, `bun x`, `uv tool run`, `podman run`, also by absolute path) whose command has no word ending in `@<version>`, `==<version>` or `:<version>` (a floating `npx -y pkg` resolves to whatever is published today); with `server-version` pinned, a server that reports another `serverInfo.version`. The two are separate fields because servers often report a hard-coded version: `@modelcontextprotocol/server-filesystem@2025.8.21` reports `0.2.0`;
- a server the scanner could not reach: its hash cannot be verified;
- a hash that differs from the lockfile or from the entry (next section);
- a skill folder or plugin manifest (`.claude/skills/*`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, or the `skills` input) with no entry by path;
- with `local-only: false`, a missing analysis response or an `error` in it: the analysis did not run, so it is not a pass;
- an allowlist with a `version` other than `1`, or with two entries of the same server name or skill path.

### Which list: org or repository

The bundled list is the org list, reviewed in this repository under CODEOWNERS (`/policies/`). Its entries pin the exact command line, so it fits servers every repository declares the same way, such as a remote URL or a fixed `npx` command. A server with repository-specific arguments, and every skill (a repository path with repository content), belongs in a repository allowlist passed as `allowlist-path`. That repository then owns the review: the same PR can change the configuration, the allowlist and the lock, so put the allowlist and `.mcp-scan.lock` under CODEOWNERS with a security reviewer, as for the AI inventory:

```
/.mcp-scan.lock        @your-org/security-team
/.github/mcp-allowlist.json  @your-org/security-team
```

The allowlist is JSON, not the YAML issue #103 names, because the runner's `python3` has no YAML parser and `check.py` uses the standard library only.

## Lockfile: `.mcp-scan.lock`

The hash is sha256 over the canonical JSON of the server's `instructions` and its tools, prompts, resources and resource templates as served (null fields dropped; `instructions` reach the model context like tool descriptions), over the bytes of a manifest file, or, for a skill folder, over every file's relative path and content hash, so a script next to `SKILL.md` is pinned too. The lock records it per `config path::server name` (the path normalised, so `./.mcp.json` and `.mcp.json` are one key) and per skill path. `update-lock` keeps the locked hash of a server it could not reach rather than dropping it:

```json
{
  "servers": {".mcp.json::filesystem": "sha256:…"},
  "skills": {".claude/skills/deploy": "sha256:…"},
  "version": 1
}
```

A changed hash fails the PR until the lock **and** the allowlist entry carry the new value: that is the re-review on update. Nobody updates the lock in CI; the reviewer does it after reading what changed:

```bash
python3 -m venv /tmp/mcp-scan && /tmp/mcp-scan/bin/pip install --require-hashes --no-deps \
  -r .sparkgeo-github-actions/.github/actions/mcp-scan/requirements.txt
/tmp/mcp-scan/bin/snyk-agent-scan inspect --json --dangerously-run-mcp-servers --no-skills .mcp.json > /tmp/inspect.json
python3 -I .sparkgeo-github-actions/.github/actions/mcp-scan/check.py --root . --inspect /tmp/inspect.json \
  --allowlist .sparkgeo-github-actions/policies/ai/mcp-allowlist.json --write-lock
```

Commit the lock with the allowlist change in the same PR. A lock entry for a server or skill that is no longer declared is an error too, so the lock never carries approvals for things that left.

## Adding a server

1. Open a PR against this repository (or the repository allowlist, see above) that adds the entry: name, source, pinned version, exact command line or URL, hash from a local inspect run, reviewer and date. The review of that PR is the registration review (Step 26: scanned before registration).
2. In the consuming repository, declare the server at exactly that command line or URL, run the lock update above, and commit `.mcp-scan.lock` with the configuration.
3. The server also needs a row in `docs/ai-agents.md` (the agent registry, #102); `ai-inventory-check.yml` fails the PR without one.

## Consuming

```yaml
jobs:
  mcp-scan:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/mcp-scan.yml@<SHA>
    with:
      actions-ref: <SHA>       # same SHA as above
      # config-paths: .mcp.json,.vscode/mcp.json   # empty auto-detects
      # local-only: false      # send descriptions to Snyk and gate on fail-on
      # fail-on: medium
    # secrets:
    #   snyk-token: ${{ secrets.SNYK_TOKEN }}   # required with local-only: false
```

Other inputs: `allowlist-path`, `lock-file` (default `.mcp-scan.lock`), `skills`, `server-timeout` (default 10 s), `runs-on` (needs `python3` 3.11 or later with `venv`; ubuntu-24.04 has 3.12), `timeout-minutes`. The scanner version is the one in `requirements.txt`; the central Renovate runner (#86) bumps it. The job fails when there are errors, so a calling job that reads `error-count` needs `if: always()`.

Auto-detection covers `.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `opencode.json` and `**/mcp-config*.json` to depth four. The job summary lists every server and skill with its hash and status, the analysis findings when `local-only` is off, and every error; errors are also PR annotations.

## Limits

- Pinning `env` and the command line does not pin code: a committed `.npmrc` or `pip.conf` that redirects the registry, or an edit to a repository script the pinned command runs, changes what runs without changing the entry. Review those files with the configuration.
- Only the files the `skills` globs match are hashed. A Claude Code plugin hashes `plugin.json` by default, not its `skills/`, `commands/`, `agents/` or `hooks/`; add those folders to `skills` in a plugin repository.
- The scanner reads the first page of `tools/list`; tools on later pages are not hashed.
- The pre-check reads `mcpServers` (Claude Code, Cursor, Gemini), `servers` (VS Code) and `mcp` (opencode) blocks.

## Tested

[`tests/mcp-scan/run.sh`](../tests/mcp-scan/run.sh) runs the scanner against a fixture repository with one stdio and one Streamable HTTP server ([`server.py`](../tests/mcp-scan/fixtures/server.py), standard library), then checks the happy path, a changed tool description through an unpinned `env`, an edited skill, a new file in a skill folder, a removed skill, a new skill and plugin manifest, each allowlist rule, `update-lock`, the three `fail-on` bands and their edges over a recorded scan response, a failed and a missing analysis, annotation escaping, path spelling, the allowlist schema, and the pre-check (an unlisted server, a second config file that reuses a name, a file with comments). The CI job then runs the composite end to end on the fixture repository copied into the workspace, and once more with a rogue server added, which the pre-check must stop before it starts. The CI job does not prove that `local-only` stays on the runner: `harden-runner` runs in audit mode, and on Blacksmith runners it is currently a no-op. Until egress is blocked (#139), that claim rests on the scanner's documented `inspect` behaviour.
