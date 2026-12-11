# DAST

The DAST workflows are listed in the [README](../README.md#dast-baseline-zap). This page covers what an operator needs before running an agent that attacks a live environment.

## Strix (autonomous pentest agent)

[`dast-strix.yml`](../.github/workflows/dast-strix.yml), and the `strix` toggle of [`dast-scheduled.yml`](../.github/workflows/dast-scheduled.yml), run [Strix](https://github.com/usestrix/strix) 1.8.0 (Apache-2.0) against a staging URL (issue #188). A model (Claude, `anthropic/claude-haiku-5-5` by default) drives a browser, an intercepting proxy and a shell inside Strix's Docker sandbox, and files each finding with a proof of concept.

### Scope: web and API only, staging only

- The target is one staging URL. The production guard (`.github/actions/dast-report/guard.py`, the same as for the scheduled scan) refuses a host that misses `staging-pattern` or matches `production-pattern`, before anything is installed. It checks the name only: a staging name that resolves to production is not caught.
- Strix keeps the agent in scope with its prompt alone, and the prompt calls the target list "the starting scope, not a ceiling". The workflow adds a scope instruction (this origin only; no denial of service, load or brute-force tests; no changes to data the test account did not create), but an instruction is not a boundary.
- The boundary is the sandbox's network. The composite puts the sandbox on its own Docker network and, in iptables on the runner, drops everything it sends except to the target's addresses and the runner's DNS resolvers (`.github/actions/strix/egress.sh`). For a remote target it also drops new connections from the sandbox to the runner itself. The rules match the network's bridge interface, so a forged source address does not get past them (the sandbox has `NET_ADMIN` and `NET_RAW`). The last step removes the rules and the network. Limits:
  - the addresses are resolved once, at the start, so a target behind a CDN whose addresses change during the run loses them, and other sites on the same CDN addresses stay reachable;
  - DNS through the runner's resolver stays open, and a resolver answers for any name, so DNS can still carry data out;
  - a `localhost` target is reached on the runner itself, which then stays reachable.
- Strix's own process, with the model key, runs on the runner and reaches the model endpoint, PyPI and ghcr.io. It does not run in the sandbox, and its egress is not limited.
- **Security-agent rule 8** names `harden-runner` with `egress-policy: block` or an egress proxy. This workflow meets its intent for the agent's tools with the iptables allowlist above, below the tool and around the sandbox, not with either of those: `harden-runner` sends telemetry to a third party, which the DAST workflows avoid in private repositories, and no egress proxy exists yet. Use a runner whose own egress goes through a proxy for stronger isolation.
- Identity and network paths (Active Directory, VPN, cloud IAM) are out of scope: #174.

### State changes

The exploits are real requests: SQL injection, stored XSS, account and object changes. Expect test data to be created and changed on every run. So:

- point it only at a staging environment that can be reset, never at one shared with a demo or a customer;
- a second run against the same target queues behind a running one instead of cancelling it, so a cancelled run does not leave half-written data behind;
- `max-budget-usd` and `run-minutes` bound each run; Strix stops cleanly at either and keeps its findings so far.

### The test account

Create a dedicated account on staging for Strix (security-agent rule 7): never a person's account, with the least role that reaches the features under test, and no access to anything outside staging. Pass it as `DAST_TEST_USER` and `DAST_TEST_PASSWORD`.

Strix has no credentials flag, so the account goes into the agent's instruction. That means:

- the model provider receives the password;
- Strix writes it into its run record and state database, which the composite never keeps;
- the composite replaces it (and the model key) with `[redacted]` in the report files it does keep.

Rotate the password if a report or log ever shows it. Never give the account a password used anywhere else.

### Findings

Strix requires a proof of concept with every finding, but does not run it. The composite counts a finding as **confirmed** only when the agent rated it `confidence: high` (Strix tells the agent that a finding it could not execute is at best `medium`), wrote a proof of concept, and cited HTTP exchanges that Strix checked against its proxy history. Everything else is `ai-informational` (security-agent rule 6): listed, never on the SLA clock, never in the gate.

- **Tracking issue** (private repositories only): one per target host, `DAST Strix: <host>`, with confirmed and informational findings in separate tables, labelled `security-finding` and the `sla:*` label of the worst confirmed finding, or `ai-informational` when nothing is confirmed. A new finding adds a comment. After checking a finding, label the issue `ai-review:true-positive` or `ai-review:false-positive` (rule 9).
- **SARIF** (private repositories only): one result per finding, located at its URL (or its source file for a white-box finding). Unconfirmed findings are notes tagged `ai-informational`.
- **Artefact** (`retention-days`, default 30): `findings.json`, `strix.sarif`, the summary, and Strix's report files. They hold working exploit code: keep the repository private.
- **Gate**: off by default. `gating: true` fails the run on confirmed findings at or above `fail-on-severity`; leave it off unless the security team decides otherwise.

### Model, key and cost

- One key for this agent, on the `strix` environment (rule 2). Register the agent in the calling repository's `docs/ai-agents.md` before it gets the key.
- Create the `strix` environment yourself, with required reviewers if each run should wait for approval. GitHub creates a missing environment on the first run with no protection rules, so until an admin sets it up, runs are not held and the key is the caller's.
- `llm-api-base` sends the model calls to the Step 26 gateway once it exists. The gateway must speak the provider's own API (for Claude, the Messages API): Strix routes Claude through LiteLLM, which sends every call to that base URL.
- Reasoning effort is `medium` (Strix's default, `high`, turns on extended thinking). `max-budget-usd` caps the model spend of a run: 2 USD by default, 10 USD for the weekly deep run in `dast-scheduled.yml`.
- Telemetry (PostHog, Scarf) and the update check are off.
- `source-directory` adds the checkout as a white-box target. That sends the source to the model provider; on a pull request Strix narrows it to the changed files.

### Upgrading Strix

1. Regenerate `.github/actions/strix/requirements.txt` with the command in `requirements.in`, with `--exclude-newer` a week back. Drop the `cryptography` override in `overrides.txt` once Strix no longer caps it below 49.
2. Read the new release's sandbox image tag (`STRIX_IMAGE` default in `strix/config/settings.py`), and pin its digest as the composite's `image` default.
3. Check that the CLI flags the composite passes (`-n`, `-t`, `-m`, `--max-budget`, `--config`, `--instruction-file`) and the report fields `report.py` reads (`confidence`, `poc_script_code`, `http_exchange_ids`) still exist.

### Shannon, the white-box alternative

[Shannon](https://github.com/KeygraphHQ/shannon) (AGPL-3.0) tests a running staging URL with the source code beside it. It writes SARIF natively and marks each finding `exploited` or not, so its gate can use that status alone. Its GitHub Action requires a private repository. Prefer it when a white-box run with the full source is wanted and the AGPL-3.0 licence is acceptable for the use; it is not wired into this repository.
