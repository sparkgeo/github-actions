# AI agents and MCP servers

The agent registry for this repository (SecOps plan Step 26, issue #102). Every file that configures an AI agent, assistant or MCP server, matched by [`policies/ai/agent-config-patterns.txt`](../policies/ai/agent-config-patterns.txt), has one row here, and `ai-inventory-check.yml` fails the PR when it does not. Nothing gets a credential until it is on this list; the kill switch is written before the first run and drilled once.

## Columns

| Column | Values |
|---|---|
| Name | Short name used in issues and the kill-switch drill |
| Config path | Glob(s) the row covers, relative to the repository root; several separated by `<br>`. `*` and `?` stay within one path segment, `**` crosses segments, anything else is literal. Write a literal pipe as `\|` |
| Provider | Anthropic, Google, OpenAI, GitHub, self-hosted (model and gateway) |
| Class | `on-behalf-of` (acts as the user who invoked it), `autonomous`, `orchestrator` (runs sub-agents, list them in Permitted tools), `guardian` (reviews, tests, scans; never changes production) |
| Risk tier | `low` (read-only, public or internal data), `medium` (writes to the repository or reads confidential data), `high` (reaches production, secrets, or restricted data) |
| Lifecycle state | `proposed`, `active`, `suspended`, `retired` (a retired row must match no file) |
| Credential | GitHub App, OIDC, or API key, and the secret name; never a shared org key |
| Permitted tools and data classes | What it may call and the highest data class it may read |
| Write access to production | `yes` / `no` |
| Human approval required | `yes` / `no`: a person approves each production-affecting action |
| Owner | `team-<name>` or `<user>@sparkgeo.com` |
| Kill switch | Which key to revoke, which account to disable, who may do it, and the date it was last drilled |
| DPA on file | `yes` / `no` / `n/a` for the provider |

## Inventory

| Name | Config path | Provider | Class | Risk tier | Lifecycle state | Credential | Permitted tools and data classes | Write access to production | Human approval required | Owner | Kill switch | DPA on file |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deepteam | `.github/workflows/llm-test-deepteam.yml` | Anthropic (`claude-haiku-5-5` by default) | `guardian` | `low` | `proposed` | API key `LLM_API_KEY`: the shared repository secret today; its own secret on the `deepteam` environment once an admin creates one | Writes attacks and judges replies; no tools. Reads the test suite's prompts and the replies of the service under test (the mock target in this repository's CI); internal data at most | `no` | `no` | `team-security` | Revoke the key in the Anthropic console, or delete the secret: today the repository secret `LLM_API_KEY` (shared), later the `deepteam` environment's own; any security-team admin. Not drilled yet | not recorded: confirm before the service under test sends customer data |
| e2e-ai | `.github/workflows/e2e-ai-playwright.yml` | Anthropic (`claude-haiku-5-5` by default, through Stagehand; the Step 26 gateway once it exists) | `guardian` | `medium` | `proposed` | API key `LLM_API_KEY` on the calling repository's `e2e-ai` environment. This repository's CI passes a placeholder to a mock model | A browser on staging, driven by Stagehand (act, extract, observe in the Playwright specs; the sweep agent's browser tools, with no shell, code execution or web search), as a separate Linux user whose egress reaches only the target, the model endpoint, the hosts in `allowed-hosts`, 127.0.0.0/8 and DNS. Signs in as two dedicated test accounts with plain Playwright and hands Stagehand their cookies (the specs never give Stagehand a password; the passwords are in the test process's environment) and changes test data there. Reads the staging pages; screenshots and the model's inputs go into the artefact; internal data at most | `no` | `no` | `team-security` | Revoke the key in the Anthropic console, or delete the `e2e-ai` environment's `LLM_API_KEY`; disable the two staging test accounts; or remove the calling job (here, `e2e-ai-workflow` in `ci-ai.yml`). Any security-team admin. Not drilled yet | not recorded: confirm before staging holds customer data |
| llm-review | `.github/workflows/sast-llm-review.yml` | Anthropic (`claude-haiku-5-5` by default) | `guardian` | `low` | `proposed` | API key `LLM_API_KEY`: the shared repository secret today; its own secret on the `llm-review` environment once an admin creates one | Reads the changed files of a same-repository pull request (source code: internal data) and the base commit's `.github/llm-review.md`; no tools. A separate job posts `COMMENT` reviews with `pull-requests: write` and no key | `no` | `no` | `team-security` | Revoke the key in the Anthropic console, or delete the secret: today the repository secret `LLM_API_KEY` (shared), later the `llm-review` environment's own; or remove the `llm-review-workflow` job from `ci-ai.yml`. Any security-team admin. Not drilled yet | not recorded: confirm before a private repository sends its code |
| pyrit | `.github/workflows/llm-redteam-pyrit.yml` | Anthropic (`claude-haiku-5-5` by default, through its OpenAI-compatible endpoint; the Step 26 gateway once it exists) | `guardian` | `low` | `proposed` | API key `LLM_API_KEY`: the shared repository secret today; its own secret on the `pyrit` environment once an admin creates one | Writes multi-turn attacks and scores the replies; no tools. Reads the campaign's objectives and the replies of the service under test (a mock in this repository's CI, which spends no tokens); internal data at most. Each run is meant to wait for the `pyrit` environment's required reviewers: `no` until an admin sets them | `no` | `no` | `team-security` | Revoke the key in the Anthropic console, or delete the secret: today the repository secret `LLM_API_KEY` (shared), later the `pyrit` environment's own; or remove the `pyrit-workflow` job from `ci-ai.yml`. Any security-team admin. Not drilled yet | not recorded: confirm before the service under test sends customer data |
| strix | `.github/workflows/dast-strix.yml` | Anthropic (`claude-haiku-5-5` by default, through LiteLLM; the Step 26 gateway once it exists) | `guardian` | `medium` | `proposed` | API key `LLM_API_KEY` on the calling repository's `strix` environment. This repository's CI passes a placeholder to a fake CLI and calls no model | A browser, an intercepting proxy, a shell and an exploit runtime in Strix's Docker sandbox, whose egress is limited to the staging target; logs in with a dedicated staging test account and changes test data there. Reads the staging application's pages and API replies, and the source when `source-directory` is set; internal data at most. `dast-scheduled.yml` runs the same composite when its `strix` input is true (off by default) | `no` | `no` | `team-security` | Revoke the key in the Anthropic console, or delete the `strix` environment's `LLM_API_KEY`; disable the staging test account; or remove the calling job (here, `strix-workflow` in `ci-ai.yml`). Any security-team admin. Not drilled yet | not recorded: confirm before staging holds customer data |

The Gemini CLI review, triage and plan-execute workflows were removed in #133; their rows went with them. Add a row before adding a configuration file.

## Adding an agent

1. Add the row with every column filled; `lifecycle state: proposed` until the kill switch has been drilled once.
2. Register the credential at the Step 26 gateway or as a repository secret named in the Credential column; one key per agent.
3. Add the configuration file; the check now passes.
4. Follow the [security-agent rule](ai-security-agent-rule.md) (issue #186) for every CI-hosted agent (reviewers, triage, testers, scanners, pentest agents): copy its table into the PR with each row ticked.
