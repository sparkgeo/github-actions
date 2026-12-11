# AI-assisted browser testing

Deterministic Playwright ([`e2e-playwright.yml`](../.github/workflows/e2e-playwright.yml), issue #75) stays the merge gate. [`e2e-ai-playwright.yml`](../.github/workflows/e2e-ai-playwright.yml) (issue #182) adds three things deterministic tests do badly:

- assertions that break on every DOM change;
- checks nobody has written against a running app;
- exploratory testing before a release.

Each AI step is non-deterministic, costs tokens and reads everything on the page. It runs under the security-agent rule ([docs/ai-security-agent-rule.md](ai-security-agent-rule.md)) like any agent that holds a signed-in session.

## Tools

- **[Stagehand](https://github.com/browserbase/stagehand) 3.x** drives the AI steps, with Claude (`claude-haiku-5-5` by default). Issue #182 names Midscene, but Midscene supports no Claude model. Stagehand works on a Playwright page and takes an Anthropic key.
  - `act` clicks or selects what an instruction describes.
  - `extract` reads typed values from the page.
  - `observe` lists matching elements.
- **Stagehand 4.x** is not used: it sends inference to Browserbase's hosted runtime.
- **The sweep** is a Stagehand agent with browser tools only: no shell, no code execution and no web search.
  - It replaces browser-use: from 1.0, browser-use drives the browser by running Python the model writes.

## Writing an AI-assisted spec

Put Stagehand specs in their own Playwright project (`ai` by default, input `ai-project`), next to the deterministic ones. [`tests/e2e-ai/fixtures/project`](../tests/e2e-ai/fixtures/project) is a complete example:

- `playwright.config.js`: a `setup` project and the `ai` and `tenant-isolation` projects, which depend on it, with `workers: 1`.
- `tests/auth.setup.js`: signs each test user in with plain Playwright and saves its storage state. Its project records no trace, because a trace records what `fill()` typed.
- `tests/stagehand.js`: starts Stagehand with Playwright's Chromium and a fresh profile, connects Playwright to it over CDP and adds the user's cookies. It then records a Playwright trace of that page. Copy it.
- `tests/ai.spec.js` and `tests/tenant-isolation.spec.js`: the samples.

Rules for the specs:

- **Never give Stagehand a credential.** Sign in with plain Playwright in the setup project; Stagehand gets cookies. The passwords are in the test process's environment, so this is a rule for the specs, not something the workflow enforces: review it in each spec.
- **Type with Playwright, not with `act`.** Navigate, fill fields and assert with Playwright. Use Stagehand for the step that needs judgement: finding a control by its meaning, or reading whether something is shown. Test data then stays out of the instructions.
- **Assert with `expect`.** Stagehand has no assert. Ask `extract` for a boolean, then `expect` it.
- **No write action against production.** The guard refuses production hosts (`blocked-hosts`, `production-pattern`) and hosts that miss `staging-pattern`, before any request.

The workflow passes these variables to the specs, and no others besides `PATH` and npm's `npm_config_update_notifier`:

| Variable | What it is |
|---|---|
| `BASE_URL`, `TARGET_URL` | `target-url` |
| `STAGEHAND_MODEL` | `anthropic/<model>` |
| `ANTHROPIC_API_KEY` | The agent's `LLM_API_KEY` |
| `ANTHROPIC_BASE_URL` | `model-base-url`, when set |
| `E2E_TEST_USER`, `E2E_TEST_PASSWORD` | Test user 1 |
| `E2E_TEST_USER_2`, `E2E_TEST_PASSWORD_2` | Test user 2 (`tenant-isolation`) |
| `E2E_AI_RESULTS` | Directory for `tenant-isolation.jsonl` |
| `PLAYWRIGHT_JSON_OUTPUT_FILE`, `PLAYWRIGHT_JUNIT_OUTPUT_FILE` | Where the reports go |
| `MAX_STEPS`, `SWEEP_PROMPT` | The sweep's limit and instruction |
| `CI` | `true` |

## Retries

The run uses `--retries 1`:

- a test that passes on its retry is reported as an unstable AI step (a warning);
- a test that fails twice is reported as a step to replace with a deterministic one (an error).

It is not retried again. The job stays green either way (rule 5). A failed dependency project, such as `setup`, counts as failed: the tests that need it did not run.

## Tenant isolation (Step 37)

With `tenant-isolation: true`, the project named `tenant-isolation` runs too:

1. User 1 creates objects with plain Playwright, each with a unique value such as a title with a timestamp.
2. User 2 opens each one's URL in Stagehand, after the spec checks that user 2 is signed in.
3. The spec looks for the unique value on the page with Playwright (`found`), and `extract` asks the model whether the object is shown (`shown`).
4. The spec records `{url, status, found, shown}` with `recordTenantResult(testInfo, ...)`, which adds the test id and the attempt. Only each test's last attempt counts, so a retry does not count one read twice.

What happens next depends on the result:

- **HTTP 2xx and found:** a confirmed cross-tenant read, a Critical under Step 25. In a private repository it opens or updates the `E2E tenant isolation: <host>` issue with `security-finding` and `sla:critical`. A later run without a confirmed read only comments on that issue; a person closes it once fixed.
- **Shown or found without that evidence:** `ai-informational`, for a person to check (rule 6). A single-page app that answers 200 for every path needs `found`, not the status, to tell a read from a refusal.

Two test accounts in two tenants are needed: `E2E_TEST_USER` / `E2E_TEST_PASSWORD` and `E2E_TEST_USER_2` / `E2E_TEST_PASSWORD_2`.

## Exploratory sweep

With `sweep: true`, on `release` and `workflow_dispatch` events only, a Stagehand agent works through `sweep-prompt` against `target-url`.

- **Its limits:** `sweep-max-steps` (default 40) and `run-minutes`. Its system prompt keeps it on the target's origin and forbids payments, deletions, invitations and account changes. Those are instructions to the model, not a boundary; the sandbox below is the boundary.
- **Its output:** the agent's report (`results/sweep.json`) and what Stagehand sent to the model (`inference_summary/`) are in the `<artifact-name>-sweep` artefact; the sweep records no Playwright trace. A sweep stopped by `run-minutes` keeps the report so far. Triage them under Step 25 before the release. They stay `ai-informational` until a person reproduces a finding.

## Sandbox and egress (rule 8)

[`.github/actions/e2e-ai/sandbox.sh`](../.github/actions/e2e-ai/sandbox.sh) creates a Linux user, `e2eai`, without sudo or the docker group. The tests and the sweep run as that user. iptables `OUTPUT` rules on its uid allow only:

- `127.0.0.0/8` and `::1`;
- the target's addresses;
- the model endpoint's addresses (`api.anthropic.com`, or `model-base-url`);
- the addresses of each host in `allowed-hosts`: the staging app's API, SSO or asset hosts. The guard refuses one that is in `blocked-hosts` or matches `production-pattern`;
- the runner's DNS resolvers.

They reject everything else, including the runner's other addresses and the cloud metadata service. The rules cover every process the user starts: the test runner holding the key, the browser, and whatever a page makes the browser fetch.

The sandbox gets the workspace without `.git` and only the variables in the table above, through a file only it can read. The runner's token never reaches it.

Limits:

- IPv4 only: the target, the model and the allowed hosts need IPv4 addresses, and IPv6 other than `::1` is rejected.
- Addresses are resolved once, at the start. A target behind a CDN whose addresses change during the run loses them. Other sites on the same CDN addresses stay reachable.
- DNS through the runner's resolvers stays open and can carry data out.
- `127.0.0.0/8` stays open, so services listening on the runner's loopback are reachable. A target or mock on `127.0.0.1` needs it.
- The key, the passwords and Chromium share the sandbox user. Chromium runs without its own sandbox (Ubuntu 24.04 restricts the user namespaces it needs), so a page that exploits the browser can read the key. The egress rules still bind it.
- Install, the browser download and the artefact upload run as the runner user, outside the sandbox: the npm registry, `cdn.playwright.dev` and GitHub.

## Audit log and retention (rule 7)

The artefact (`e2e-ai`, and `e2e-ai-sweep` for the sweep) is the audit log. It holds:

- the Playwright JSON and JUnit reports;
- a Playwright trace of each Stagehand page: screenshots, DOM snapshots and actions;
- `inference_summary/`: what Stagehand sent to the model and what came back.

Before upload, the key, the test passwords and the signed-in users' cookie and localStorage values (from the storage-state files in `playwright/.auth/`) are replaced where they appear as written, JSON-escaped, URL-encoded or HTML-escaped, in files and inside zipped traces. Another encoding, such as base64, is not caught. The results are copied out as the sandbox user, regular files only, so a link the sandbox made is never followed. Classify the artefact by what the screenshots show (Step 23, [docs/data-classification.md](data-classification.md)). `retention-days` defaults to 7 for that reason. In a public repository anyone can download it, so the workflow refuses to run there unless `allow-public-repo: true`.

## Recording tests with Playwright MCP

[Playwright MCP](https://github.com/microsoft/playwright-mcp) lets a coding agent drive a browser and write the spec as it goes. Use it on a developer machine, never in CI:

1. Point it at a local or staging build, signed in as a test account. Never use a personal session or production.
2. Have it record the journey as a plain Playwright spec. Use Stagehand calls only where a step needs them.
3. Open a pull request with the spec. It becomes part of the gate only after it passes the deterministic suite (`e2e-playwright.yml`) and a person has reviewed it.

## Setting up a repository

1. **Register the agent.** Add the `e2e-ai` row to the repository's `docs/ai-agents.md` before the workflow lands (rule 1). This repository's row is a template.
2. **Create the `e2e-ai` environment.** Add required reviewers if each run should wait for approval. Its `LLM_API_KEY` secret is the agent's own Anthropic key, with a spend limit (rule 2). GitHub creates a missing environment on the first run with no protection rules.
3. **Create the test accounts.** Two dedicated test accounts on staging, in two tenants, stored as `E2E_TEST_USER`, `E2E_TEST_PASSWORD`, `E2E_TEST_USER_2` and `E2E_TEST_PASSWORD_2`.
4. **Block production.** Set `blocked-hosts` to your production hosts.
5. **Drill the kill switch** once against a non-production run: revoke the key and disable the test accounts. Then record the date in the row (rule 10).

## Cost

Each `act`, `extract` and `observe` is one model call with the page's accessibility tree; `extract` adds a short second call. At `claude-haiku-5-5` prices, a sample run of three specs costs a fraction of a cent. The sweep makes at most one call per step plus the calls its `act` and `extract` tools make.
