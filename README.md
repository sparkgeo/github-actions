# sparkgeo/github-actions

[![CI](https://github.com/sparkgeo/github-actions/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sparkgeo/github-actions/actions/workflows/ci.yml)

Reusable GitHub Actions composite actions and CI workflow for the Sparkgeo organisation.

All action references in this repo are pinned to full commit SHAs, and the `ci.yml` jobs listed in [docs/egress-allowlist.md](docs/egress-allowlist.md) run with runner egress blocked except for a per-job allowlist. See [CONTRIBUTING.md](CONTRIBUTING.md) for authoring standards and how to add new actions.

Every reusable workflow takes a required `actions-ref` input: the commit its composite actions load from. Pin it to the same SHA as the workflow. Anything but a 40-character commit SHA (an empty value, a branch, a tag) fails the run before any code loads: a branch or tag can move under the caller's pin (#282, #311).

## Workflow

| Workflow | File | Triggers | Purpose |
|---|---|---|---|
| CI | [`ci.yml`](.github/workflows/ci.yml) | `push` to `main`, `pull_request`, `schedule` (weekly), `workflow_dispatch` | Dogfoods all composite actions in this repo; serves as a live reference implementation |
| CI (AI agents) | [`ci-ai.yml`](.github/workflows/ci-ai.yml) | `push` to `main`, `pull_request`, `workflow_dispatch` | Dogfoods the AI agent and AI supply-chain workflows: `ai-inventory-check.yml`, `mcp-scan.yml`, `model-scan.yml`, `sast-llm-review.yml`, `llm-test-deepteam.yml`, `llm-redteam-pyrit.yml`, `dast-strix.yml` and `e2e-ai-playwright.yml`. Split from `ci.yml` because GitHub allows one workflow file to reference at most 50 reusable workflows |
| DR Check (OpenTofu) | [`dr-check-tofu.yml`](.github/workflows/dr-check-tofu.yml) | `workflow_call` | Reusable DR-readiness check — curated checkov backup and DR checks plus the `SPK_DR_*` graph policies; one updating PR comment grouped by resource with remediation; `strict-checks` subset fails the job |
| Serverless Scan | [`serverless-scan.yml`](.github/workflows/serverless-scan.yml) | `workflow_call` | Reusable serverless gate — trivy over Lambda deployment packages and layers, curated checkov checks plus the `SPK_SLS_*` custom policies (own role, no wildcard grants, declared log group with retention, dead-letter queue, no secrets in the environment), and a shared-role check over JSON and YAML templates (#183; see [`docs/serverless.md`](docs/serverless.md)) |
| E2E | [`e2e-playwright.yml`](.github/workflows/e2e-playwright.yml) | `workflow_call` | Reusable Playwright gate — browsers and dependencies cached, optional sharding, one check annotation per failure, traces on failure, merged HTML report |
| E2E (AI-assisted) | [`e2e-ai-playwright.yml`](.github/workflows/e2e-ai-playwright.yml) | `workflow_call` | Reusable AI-assisted browser tests against staging with Stagehand and Claude: the repo's Stagehand specs with one retry, an optional tenant-isolation project (a cross-tenant read opens a `security-finding`, `sla:critical` issue in private repositories), and a pre-release exploratory sweep by a Stagehand agent with browser tools only. Runs as a separate Linux user whose egress reaches only the target, the model, `allowed-hosts`, 127.0.0.0/8 and DNS; never gates (#182). Inputs: `working-directory`, `target-url` (required), `blocked-hosts`, `allowed-hosts`, `staging-pattern`, `production-pattern`, `ai-project` (default `ai`), `tenant-isolation`, `sweep`, `sweep-prompt`, `sweep-max-steps` (default 40), `model` (default `claude-haiku-5-5`), `model-base-url`, `run-minutes` (default 30), `timeout-minutes` (default 60), `open-issues`, `environment` (default `e2e-ai`), `require-key`, `allow-public-repo`, `runtime-version`, `install-command`, `pnpm-version`, `artifact-name` (default `e2e-ai`), `retention-days` (default 7), `runs-on`, `actions-ref` (required). Secrets `LLM_API_KEY`, `E2E_TEST_USER`, `E2E_TEST_PASSWORD`, `E2E_TEST_USER_2`, `E2E_TEST_PASSWORD_2`. Outputs `ran`, `total`, `flaky`, `failed`, `cross-tenant`, `sweep-completed`. Guide: [docs/testing.md](docs/testing.md) |
| Cost Diff (OpenTofu) | [`cost-diff-tofu.yml`](.github/workflows/cost-diff-tofu.yml) | `workflow_call` | Reusable PR cost gate — plans changed Terramate stacks (or one OpenTofu root) on base and head with a read-only OIDC role, prices both with Infracost, keeps one updating PR comment with the diff and the cost gate line, fails above the thresholds |
| Cost Diff (CDK) | [`cost-diff-cdk.yml`](.github/workflows/cost-diff-cdk.yml) | `workflow_call` | Reusable Infracost diff for AWS CDK apps: synthesises base and head, prices every CloudFormation template, keeps one PR comment updated, gates through the shared threshold, lists resource types Infracost could not estimate. Inputs: `working-directory`, `runtime`, `synth-args`, `role-arn`, `aws-region`, `usage-file`, `max-monthly-increase`, `max-percent-increase`, `cdk-version`, `artifact-name`, `runs-on`, `timeout-minutes`, `actions-ref` (#90) |
| Threat Feeds Mirror | [`threat-feeds-mirror.yml`](.github/workflows/threat-feeds-mirror.yml) | `schedule` (daily), `workflow_dispatch` | Mirrors CISA KEV, EPSS, Feodo Tracker, CISA's CSAF advisories and the Vulnrichment SSVC records of recent KEV entries (plus ThreatFox and URLhaus when `ABUSECH_AUTH_KEY` is set) into one normalised, checksummed snapshot per day, published as release assets (`threat-feeds-latest` and dated tags) for the `threat-feeds` composite |
| IOC Check | [`ioc-check.yml`](.github/workflows/ioc-check.yml) | `workflow_call` | Reusable gate — matches IPs, CIDRs, domains and URLs in IaC, container and dependency sources against the Feodo Tracker (default), ThreatFox and URLhaus C2 and malware feeds; advisory by default; changed files only on PRs, one updating PR comment; `actions-ref` is required: pin it to the same SHA as the workflow (#110, #282) |
| Dependency Reputation | [`dependency-reputation.yml`](.github/workflows/dependency-reputation.yml) | `workflow_call` | Reusable gate — for every dependency added in a PR, asks deps.dev for OSV malicious-package advisories, the upstream OpenSSF Scorecard and release recency; blocks on `MAL-*` and on a score below `min-scorecard`; one updating PR comment |
| Asset Inventory | [`asset-inventory.yml`](.github/workflows/asset-inventory.yml) | `workflow_call` | Reusable register — merges the `inventory.json` artefacts that plan jobs build with the `asset-inventory` composite, renders a tag-grouped diagram, diffs against the last published inventory on PRs and publishes a rolling `asset-inventory-latest` release on the default branch |
| Load Test | [`load-test.yml`](.github/workflows/load-test.yml) | `workflow_call` | Reusable pre-release load test — runs the repo's k6 script against a staging URL; the script's thresholds (p95, error rate, checks) are the gate; summary JSON as artefact and in the job summary. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without Blacksmith); `timeout-minutes` (default 30); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Renovate preset | [`default.json`](default.json) | `extends` (`github>sparkgeo/github-actions`) | Shared Renovate preset for every ecosystem except action pins (Dependabot): 5-day release cooldown, security fixes exempt, docker digests pinned, grouped minor/patch, lock-file maintenance off unless the repository sets a package-manager cooldown. The central runner is an example for a private repository, [`docs/examples/renovate/`](docs/examples/renovate/), because its logs name the org's repositories (#86) |
| DR Check (CDK) | [`dr-check-cdk.yml`](.github/workflows/dr-check-cdk.yml) | `workflow_call` | Reusable DR-readiness check for AWS CDK apps: `cdk synth` with cdk-nag's NIST 800-53 rev 5 pack, filtered to the backup and recovery rules in `policies/dr/cdk-nag-rules.txt`; annotations at the construct's line; one updating PR comment; `strict-rules` fail the job (#94). Inputs: `working-directory` (default `.`), `runtime` (default `node`), `rules`, `strict-rules`, `comment` (default `true`), `runs-on`, `timeout-minutes` (default 30), `actions-ref` (required, #282); outputs `violation-count`, `blocking-count` |
| Secrets Pre-commit | [`secrets-precommit.yml`](.github/workflows/secrets-precommit.yml) | `workflow_call` | Reusable Gitleaks gate — call from a consuming repo's PR workflow to block secrets in CI; `pii-rules: true` adds the shared structured-PII rules (#98) |
| Secrets PR Scan | [`secrets-scan.yml`](.github/workflows/secrets-scan.yml) | `workflow_call` | Reusable TruffleHog gate — verifies matched credentials are live; hard-blocks on verified secrets; uploads SARIF to the Security tab; `defectdojo: true` (with the optional `DEFECTDOJO_URL` / `DEFECTDOJO_TOKEN` secrets) re-imports the SARIF into DefectDojo from default-branch runs ([DefectDojo hand-off](docs/gate-policy.md#defectdojo-hand-off)) |
| Lint Pre-commit | [`lint-precommit.yml`](.github/workflows/lint-precommit.yml) | `workflow_call` | Reusable gate that runs the consuming repo's `.pre-commit-config.yaml` hooks in CI; language-agnostic; shared across app/IaC/Helm lint stages |
| Dependency Scan (Go) | [`dep-scan-go.yml`](.github/workflows/dep-scan-go.yml) | `workflow_call` | Reusable govulncheck gate for Go modules: fails only on advisories whose vulnerable function the code calls; imported-not-called and module-only advisories are informational one SLA row down; govulncheck SARIF to the Security tab, one category per module (#180). Standard-library advisories are matched against the module's Go (`stdlib-version`, default from go.mod). Outputs `reachable-count`, `imported-count`, `module-count`. Inputs `runs-on` (default Blacksmith 2 vCPU), `timeout-minutes` (default 20), `actions-ref` (required, #282) |
| AI Inventory Check | [`ai-inventory-check.yml`](.github/workflows/ai-inventory-check.yml) | `workflow_call` | Reusable gate for the AI agent registry: every file that configures an agent, assistant or MCP server (patterns in [`policies/ai/agent-config-patterns.txt`](policies/ai/agent-config-patterns.txt)) needs a row in `docs/ai-agents.md` with owner, class, risk tier, lifecycle state and kill switch (#102). Inputs `inventory-path`, `extra-patterns`, `exclude` (default `.git,node_modules`), `runs-on` (default Blacksmith 2 vCPU), `timeout-minutes` (default 5), `actions-ref` (required, #282); outputs `file-count`, `row-count`, `error-count` |
| MCP Scan | [`mcp-scan.yml`](.github/workflows/mcp-scan.yml) | `workflow_call` | Reusable gate for MCP servers and skills: every declared server must be on [`policies/ai/mcp-allowlist.json`](policies/ai/mcp-allowlist.json) at its pinned command line or URL and version, with tool-description hashes matching `.mcp-scan.lock`; `local-only` keeps descriptions on the runner (#103) |
| Model Scan | [`model-scan.yml`](.github/workflows/model-scan.yml) | `workflow_call` | Reusable gate for serialized models: modelscan severity gate, Sigstore model-signing verification, hash pins for models loaded at runtime (`models.json`), CycloneDX ML-BOM (`sbom/mlbom.cdx.json`) covering models, MCP servers, skills and agents, uploaded as the `mlbom` artefact (#104). Inputs: `paths` (default: repository root), `fail-on-severity` (default: `high`), `mlbom` (default: `true`), `verify-signature` (`none`/`sigstore`/`key`, default: `none`), `require-signature` (needs verify), `signature-identity` (required for `sigstore`), `signature-identity-provider`, `public-key` (PEM text, required for `key`), `tensorflow` (default: `false`), `artifact-name` (default: `mlbom`; distinct per call), `runs-on`, `timeout-minutes`, `actions-ref` (required: pin it to the workflow SHA, #282). Outputs `model-count`, `error-count` |
| Lint App | [`lint-app.yml`](.github/workflows/lint-app.yml) | `workflow_call` | Reusable MegaLinter gate — auto-detects all languages, blocks on any linter error, uploads SARIF to the Security tab |
| Lint IaC | [`lint-iac.yml`](.github/workflows/lint-iac.yml) | `workflow_call` | Reusable tflint gate — recursive Terraform/OpenTofu lint, provider-agnostic via `.tflint.hcl`, inline PR annotations, plugin caching; enforces the [tagging standard](#tagging-standard) with `require-tags` |
| License Scan | [`license-scan.yml`](.github/workflows/license-scan.yml) | `workflow_call` | Reusable licence gate — dependency review with the allowlist from [`docs/license-policy.md`](docs/license-policy.md); `allow-with-notice` adds the weak-copyleft class; blocks on vulnerable additions by `fail-on-severity` (`allow-ghsas` skips named advisories); `runs-on` defaults to Blacksmith x64 (#69) |
| IaC Scan | [`iac-scan.yml`](.github/workflows/iac-scan.yml) | `workflow_call` | Reusable checkov gate — Terraform/OpenTofu/CloudFormation misconfiguration scan, cloud-agnostic, PR annotations, SARIF to Security tab; blocks on `fail-on-severity`; `ai-services` (default `true`; `false` turns it off) adds the managed-AI logging controls `SPK_AI_1`–`SPK_AI_3` from `policies/ai` (#189); `runs-on` defaults to Blacksmith x64 (x64 only); `actions-ref` is required: pin it to the same SHA as the workflow (#6, #282) |
| CSPM Scan | [`cspm-scan.yml`](.github/workflows/cspm-scan.yml) | `workflow_call` (from `schedule`) | Reusable cloud posture scan with prowler from a private repository: assumes a read-only audit role via OIDC, runs the `compliance` frameworks (default `cis_7.0_aws`) and, with `ai-services` (default `true`), every Bedrock and SageMaker check; SARIF to the Security tab, reports kept `retention-days`, optional DefectDojo import; blocks on `fail-on-severity` (default `critical`) (#78). Inputs: `role-arn` (required), `provider` (`aws` only), `aws-region`, `regions` (default: every enabled region), `role-duration-seconds` (default 3600, per run), `sarif-upload`, `defectdojo-product` (default: the calling repository's name), `defectdojo-environment`, `report-name` (default `cspm`), `allow-public-repo` (default `false`), `runs-on`, `timeout-minutes` (default 120), `actions-ref` (required); secrets `DEFECTDOJO_URL`, `DEFECTDOJO_TOKEN`; output `blocking-count` |
| Verify (Map) | [`verify-map.yml`](.github/workflows/verify-map.yml) | `workflow_call` | Reusable verification path-map check: validates `verify.yml`, resolves changed files to rungs and tools (HIGH_RISK_GLOBS fallback without a map), flags high-risk paths with no rung, requires the PR body's verification table at Standard; writes `verify-map.json` (artifact `verify-map`, `retention-days` default 90) for the `verify-*.yml` workflows; outputs `mapped-count`, `bare-high-risk-count`, `error-count`, `fallback`; `runs-on` defaults to Blacksmith x64 (#132) |
| Verify (Python) | [`verify-python.yml`](.github/workflows/verify-python.yml) | `workflow_call` | Reusable Python verification rungs: `mypy --strict` on changed files, contract census (icontract, deal, PEP 316, trailing assert; opaque C-extension boundaries reported), CrossHair symbolic execution (counterexample blocks), `pytest -m property`, `crosshair diffbehavior` on the `refactor` label, `mutmut` at tier standard; a read-only verify job and a report job that posts one rolling PR comment (by marker) and SARIF annotations, gate last (#125). Outputs `counterexamples`, `unverified`, `bare-high-risk`, `mutation-score`, `blocking`; `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (Go) | [`verify-go.yml`](.github/workflows/verify-go.yml) | `workflow_call` | Reusable Go verification rungs: `go vet`, pinned staticcheck/nilaway/errcheck, Fuzz*-target coverage of mapped exported functions (AST), per-PR fuzz with crashers reproduced in the PR comment, rapid/quick properties, corpus hygiene, gremlins at tier standard; a read-only `go` job runs the project and a `report` job that runs no project code posts one rolling PR comment (by marker), gate last; fuzz corpus cache under the `fuzz-go-` prefix, saved from the default branch (#126). Outputs `crashers`, `mutation-score`, `blocking`; `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (TypeScript) | [`verify-ts.yml`](.github/workflows/verify-ts.yml) | `workflow_call` | Reusable TypeScript verification rungs: `tsc` under the strictest flags (changed files only), typescript-eslint strict, zod/valibot and fast-check census, entry-point schema-parse AST check on mapped paths; XState model-based paths and Stryker at tier standard; a read-only `ts` job runs the project and a `report` job that runs no project code posts one rolling PR comment (by marker), gate last (#127). Outputs `ts-errors-changed`, `mutation-score`, `blocking`; `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (Dafny) | [`verify-dafny.yml`](.github/workflows/verify-dafny.yml) | `workflow_call` | Reusable Dafny check: `dafny verify` over the tree (pinned, checksum-verified release), then each target (py, go, js) translated and diffed against the committed compiled output so services import the proven code; failed proof or drift blocks; a read-only `dafny` job and a `report` job that posts one rolling PR comment (by marker), gate last (#128). Outputs `dafny`, `drift`, `blocking`; `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (Gobra) | [`verify-gobra.yml`](.github/workflows/verify-gobra.yml) | `workflow_call` | Reusable Gobra check: proves `//@ requires` / `//@ ensures` annotations on pure Go packages (from the input or the `gobra` rung in `verify.yml`) with the digest-pinned Gobra image and a cached Viper backend; verification, unsupported-construct and type-check errors reported apart (#129). Inputs: `packages`, `working-directory` (default `.`), `map-path` (default `verify.yml`), `gobra-image` (digest), `fail-on-unsupported` (default `true`), `timeout-minutes` per package (default 20), `verify-timeout-minutes` (default 45). Outputs `gobra`, `blocking`. A read-only `gobra` job and a `report` job that posts one rolling PR comment (by marker) naming the verified commit, skipped once the PR head has moved on (gate merges on the check, not the comment), gate last. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (Models) | [`verify-models.yml`](.github/workflows/verify-models.yml) | `workflow_call` | Reusable model checking: TLC (optionally Apalache) on every changed `.tla` with a `.cfg` and Alloy on every changed `.als`, plus the specs whose mapped code changed; violations, counterexample instances and vacuous runs block with the trace in the PR comment; a model-drift reminder when covered code changed without its spec (#130). Inputs: `specs` (explicit list), `specs-dir` (default `specs/`), `map-path`, `tlc-workers`, `use-apalache`, `timeout-minutes` (default 30), `artifact-name`. Outputs `tla`, `alloy`, `blocking`. A read-only `models` job and a `report` job that posts one rolling PR comment (by marker), gate last. `runs-on` defaults to Blacksmith x64 (x64 only; use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Verify (Lean) | [`verify-lean.yml`](.github/workflows/verify-lean.yml) | `workflow_call` | Reusable machine-checked proof gate: `lake build --wfail` (any `sorry` fails) with the Mathlib cache, `.olean` tree and build log kept as evidence (400 days); a `kani` job runs `cargo kani` when a `kani::proof` harness exists; one comment and gate over both (#131). Inputs: `project-dir` (default `proofs/`), `lean-toolchain`, `use-mathlib-cache`, `retain-artifacts-days` (default 400), `kani-dir`, `kani-version`, `timeout-minutes` (default 60), `artifact-name`, `gate` (default `true`; `false` reports only). Outputs `lean`, `kani`, `blocking`. Read-only `lean` and `kani` jobs and a `report` job that posts one rolling PR comment (by marker), gate last; the Lean cache is saved only from the default branch. `runs-on` defaults to Blacksmith x64 (x64 only; use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Accessibility Scan | [`a11y-scan.yml`](.github/workflows/a11y-scan.yml) | `workflow_call` | Reusable WCAG 2.1 AA gate — axe-core against a preview URL or a static build served in the job, rules scoped by `tags`, JSON and HTML reports as an artefact, violations in the job summary; `fail-on-violations: false` is report-only (#70). Inputs: `target-url`, `build-dir` (default `dist`), `build-command`, `node-version` (default `22`), `spa-fallback`, `urls-file`, `tags`, `fail-on-violations` (default `true`), `load-delay`, `page-timeout` (default `90` s), `artifact-name` (default `a11y-report`; distinct per call), `retention-days` (default `14`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `20`), `actions-ref` (pin to the same SHA as the workflow). Outputs (strings, empty if the job fails early): `violation-count`, `element-count`, `page-count`. Caller grants `contents: read` |
| Fuzz | [`fuzz.yml`](.github/workflows/fuzz.yml) | `workflow_call` | Reusable scheduled fuzz run — atheris (python), `go test -fuzz` (go) or cargo-fuzz (rust) per target for `duration`; crash inputs and corpus as artefacts, corpus cached between runs, a `fuzz-crash` tracking issue opened or updated on a new crash input (#76). Inputs: `runtime`, `targets`, `duration` (default `10m`), `name` (default the runtime; distinct per call when one run fuzzes a runtime twice), `working-directory`, `setup-command`, `python-version` (default `3.12`; atheris wheels exist for 3.12 to 3.14 on x86_64), `go-version`, `cargo-fuzz-version` (default `0.13.2`), `corpus-dir`, `open-issue` (default `true`), `fail-on-crash` (default `true`), `allow-public-repo` (default `false`), `retention-days` (default `14`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `120`), `actions-ref` (pin to the same SHA as the workflow). Outputs (strings, empty if the job fails early): `crash-count`, `crashing-targets`, `error-count`. Caller grants `contents: read`, plus `issues: write` for `open-issue` |
| PII Scan | [`pii-scan.yml`](.github/workflows/pii-scan.yml) | `workflow_call` | Reusable presidio gate over the text and data files a PR changes: structured entities block, free-text entities advise, `.pii-allowlist.yml` for placeholders, SARIF to the Security tab; values never shown (#97). Inputs: `include-globs`, `entities`, `block-entities` (default: `CREDIT_CARD,US_SSN,CA_SIN,IBAN_CODE`), `score-threshold` (default: `0.7`), `model` (default: `en_core_web_sm`), `allowlist-path` (default: `.pii-allowlist.yml`), `scope` (default: `changed`), `sarif-upload` (default: `true`; needs `security-events: write`), `runs-on` (default: `blacksmith-2vcpu-ubuntu-2404`), `actions-ref` (pin to the workflow SHA) |
| Anonymise Fixtures | [`anonymise-fixtures.yml`](.github/workflows/anonymise-fixtures.yml) | `workflow_call` | Reusable, environment-gated (preflight refuses an environment without required reviewers and a non-SHA `actions-ref`): masks a production dump with postgresql_anonymizer in a throwaway PostGIS container taken off the network (names, emails, phones, free text, identifiers, timestamps, geometry snapped to a geohash cell; fails on unlabelled columns), verifies the chunked dump with presidio, publishes only a clean artefact and deletes the source artefact (#123). Inputs: `source-dump-artifact`, `actions-ref` (required, a SHA), `dump-file`, `masking-rules`, `geohash-precision`, `fail-on-unlabelled`, `output-artifact`, `retention-days`, `delete-source-artifact`, `environment`, `require-reviewers`, `allowlist-path`, `postgis-package`, `runs-on` (default `ubuntu-latest`), `timeout-minutes` |
| PII Data Flow | [`pii-dataflow.yml`](.github/workflows/pii-dataflow.yml) | `workflow_call` | Reusable privado data-flow map for application repos: where personal data enters, is stored, logged and leaves; one updating PR comment with the new data elements, third-party sinks, destinations and flows against the default-branch baseline; `fail-on-new-sinks` gate; report artefact (#99). Inputs: `working-directory` (default: `.`), `fail-on-new-sinks` (default: `false`), `allow-missing-baseline` (default: `false`; bootstrap: lets `fail-on-new-sinks` pass on a PR with no baseline), `extra-args`, `comment` (default: `true`; skipped on fork and Dependabot PRs), `name` (suffix for artefacts and the comment when a repo calls it more than once), `runs-on` (default: `blacksmith-2vcpu-ubuntu-2404`), `timeout-minutes` (default: `30`), `actions-ref` (required: set it to the pinned SHA, #282) |
| DSAR Test | [`dsar-test.yml`](.github/workflows/dsar-test.yml) | `workflow_call` | Reusable scheduled harness for the repository's DSAR export and erasure scripts: PostGIS (or Postgres) service container pinned by digest, synthetic subject and bystander, assertions from `ropa.yml` `subject_keys`, evidence retained 400 days, failure issue (#122) |
| RoPA Check | [`ropa-check.yml`](.github/workflows/ropa-check.yml) | `workflow_call` | Reusable record-of-processing gate: validates `ropa.yml` against the schema and checks every sensitive store (asset inventory) and every third-party sink (privado report) has a row; one updating PR comment (skipped on fork and Dependabot PRs). Inputs: `ropa-path` (default: `ropa.yml`), `inventory-path` (default: the `asset-inventory-latest` release), `privado-report-path` (default: the newest `privado-baseline` artefact from the default branch), `privado-name`, `fail-on` (default: `missing`; `none`/`missing`/`all`), `comment` (default: `true`), `runs-on`, `timeout-minutes` (default: `10`), `actions-ref` (required: pin it to the same SHA, #282). Outputs: `activity-count`, `missing-count`, `orphan-count`, `error-count` (#119) |
| Retention Check | [`retention-check.yml`](.github/workflows/retention-check.yml) | `workflow_call` | Reusable retention and residency gate: `retention.yml` against the OpenTofu plan JSON or the CDK template (S3 lifecycle, log-group retention, RDS backups, DynamoDB TTL, AWS Backup expiry, regions); one updating PR comment per store declared/implemented/status; `fail-on` none/mismatch/all (#120). Inputs: `retention-path` (default `retention.yml`, repository root), `plan-artifact` (from an earlier job; never commit a plan), `plan-json` or `template` (path inside it), `name` (distinct per call), `region`, `fail-on` (default `mismatch`), `comment` (default `true`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `10`), `actions-ref` (pin to the same SHA as the workflow). Outputs: `store-count`, `finding-count`, `error-count`. Caller grants `contents: read`, `pull-requests: write` |
| Privacy Review Gate | [`privacy-review-gate.yml`](.github/workflows/privacy-review-gate.yml) | `workflow_call` | Reusable PR gate for changes touching personal data: triggered by privacy paths, a store from `ropa.yml`, a new privado data flow or a filled-in PIA section; requires the `privacy-review` label, the privacy owner's approval on the current head and a PIA link; re-evaluates on pushes, label and body edits, and reviews (#121). Inputs: `privacy-paths`, `ropa-path` (default `ropa.yml`), `retention-path` (default `retention.yml`), `privacy-owner` (default `sparkgeo/privacy`), `privacy-reviewers`, `pia-link-pattern` (default `docs/pia/`), `use-privado-signal` (default `true`), `privado-name`, `pia-heading` (default `## Privacy impact`), `label` (default `privacy-review`), `comment` (default `true`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `10`), `actions-ref` (pin to the same SHA as the workflow); secret `reviewer-token` (members:read). Outputs: `triggered`, `complete`. Caller grants `contents: read`, `pull-requests: write`, `actions: read` |
| Lint Helm | [`lint-helm.yml`](.github/workflows/lint-helm.yml) | `workflow_call` | Reusable kubeconform gate — renders Helm charts / Kustomize overlays and validates against Kubernetes API schemas; blocks on schema errors |
| DAST Baseline | [`dast-baseline.yml`](.github/workflows/dast-baseline.yml) | `workflow_call` | Reusable passive DAST gate: ZAP baseline scan of a running preview or staging URL; fails at or above `fail-on-severity`; per-repo ZAP rules file; HTML/JSON/Markdown reports as an artefact (#65). Inputs `target-url` (required), `rules-file`, `fail-on-severity` (default `high`), `spider-minutes` (default 1), `report-name` (default `zap-baseline-report`), `upload-report` (default `true`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`), `timeout-minutes` (default 20), `actions-ref` (required, #282: pin to the same SHA). Output `blocking-count`. Caller grants `contents: read` |
| DAST Nuclei | [`dast-nuclei.yml`](.github/workflows/dast-nuclei.yml) | `workflow_call` | Reusable nuclei gate: pinned templates (CVEs, misconfigurations, exposures by default) against a running preview or staging URL; rate-limited; SARIF to the Security tab; fails at or above `fail-on-severity` (#66). Inputs: `target-url` (required), `templates`, `tags`, `fail-on-severity` (default `high`), `rate-limit` (default 50), `concurrency` (default 10), `version` (default `3.11.1`), `templates-version` (default `10.5.4`), `sarif-upload` (default `true`), `runs-on`, `timeout-minutes` (default 30), `actions-ref`; secret `SCAN_HEADERS`; output `blocking-count` |
| DAST Virtual Patch Verify | [`dast-virtual-patch.yml`](.github/workflows/dast-virtual-patch.yml) | `workflow_call` (call daily while the Mitigate ticket is open) | Reusable check that a WAF virtual patch blocks its CVE (#276): the CVE's nuclei-templates check (or a reviewed raw request) must match the origin and be blocked at the edge; evidence artefact `virtual-patch-<CVE>` for the `outcome:mitigate` ticket. Inputs: `cve`, `edge-url`, `origin-url` (all required), `template-sha256`, `payload-file`, `payload-match`, `block-status` (default `403`), `block-marker`, `approved-non-get` (default `false`), `insecure-tls` (default `false`), `version`, `templates-version`, `runs-on`, `timeout-minutes` (default 15), `actions-ref` (required); output `verdict`. See [DAST Virtual Patch Verify](#dast-virtual-patch-verify) |
| DAST API | [`dast-api.yml`](.github/workflows/dast-api.yml) | `workflow_call` | Reusable API DAST gate: ZAP API scan driven by an OpenAPI, SOAP or GraphQL definition, with an optional `AUTH_HEADER` secret for authenticated operations; active rules, so non-production only; fails at or above `fail-on-severity`; reports as an artefact (#67). Inputs: `target-url` (required), `spec-url` (required for openapi and soap), `spec-format` (default `openapi`), `fail-on-severity` (default `high`), `rules-file`, `safe-mode` (default `false`), `max-scan-minutes` (default 20), `runs-on`, `timeout-minutes` (default 30), `upload-report` (default `true`), `report-name` (default `zap-api-report`), `actions-ref`; secret `AUTH_HEADER`; output `blocking-count` |
| DAST Scheduled | [`dast-scheduled.yml`](.github/workflows/dast-scheduled.yml) | `workflow_call` (from `schedule`) | Reusable weekly active DAST of staging: production guard, ZAP full scan, ZAP API scan (with `spec-url`) and nuclei, combined and gated on `fail-on-severity`; one tracking issue per target for High and Critical findings (private repositories only); reports kept `retention-days` (#68). Inputs: `target-url` (required, an origin), `spec-url`, `staging-pattern` (the allowlist; default admits `staging`, `stage`, `stg`, `dev`, `test`, `qa`, `uat`, `preview` and `sandbox` labels and loopback), `fail-on-severity` (default `high`), `production-pattern` (default refuses `prod`, `production` and `live` labels and `www.`), `rules-file`, `nuclei-templates` (default `cves,misconfiguration,exposures`), `max-scan-minutes` (default 40, at least 10 below `timeout-minutes`), `open-issues` (default `true`), `strix` (default `false`: also run the Strix pentest agent in deep mode, advisory, #188), `strix-max-budget-usd` (default `10`), `strix-environment` (default `strix`), `allow-public-repo` (default `false`), `report-name` (default `dast`, the artefact prefix), `retention-days` (default 90), `runs-on`, `timeout-minutes` (default 60), `actions-ref` (required, #282); secrets `AUTH_HEADER`, and for Strix `LLM_API_KEY`, `DAST_TEST_USER`, `DAST_TEST_PASSWORD`; output `blocking-count` |
| DAST Strix | [`dast-strix.yml`](.github/workflows/dast-strix.yml) | `workflow_call` | Reusable autonomous pentest of staging with Strix: production guard, Strix 1.8.0 from a hashed lock with a digest-pinned sandbox whose egress is limited to the target, Claude as the model, the dedicated test account; findings to SARIF and one tracking issue per target (private repositories only); a finding counts as confirmed only with high confidence, a proof of concept and recorded traffic, the rest are `ai-informational`; advisory unless `gating` (#188). Inputs: `target-url` (required), `staging-pattern`, `production-pattern`, `scan-mode` (default `quick`), `source-directory`, `model` (default `anthropic/claude-haiku-5-5`), `llm-api-base`, `max-budget-usd` (default `2`), `run-minutes` (default 30), `strix-image` (pinned digest), `gating` (default `false`), `fail-on-severity` (default `critical`), `open-issues`, `sarif-upload`, `environment` (default `strix`), `require-key`, `allow-public-repo`, `artifact-name` (default `dast-strix`), `retention-days` (default 30), `install-command` (tests), `runs-on`, `timeout-minutes` (default 45), `actions-ref` (required). Secrets `LLM_API_KEY`, `DAST_TEST_USER`, `DAST_TEST_PASSWORD`. Outputs `ran`, `total`, `confirmed`, `blocking`, `status`. Guide: [docs/dast.md](docs/dast.md#strix-autonomous-pentest-agent) |
| Supplier SBOM Intake | [`supplier-sbom.yml`](.github/workflows/supplier-sbom.yml) | `workflow_call` | Reusable vendor-delivery intake: validates the vendor's SBOM (SPDX converted to CycloneDX) or builds one from the delivered binary with cve-bin-tool, keeps it as an artefact, and in a separate job uploads it with the vendor's VEX to Dependency-Track when the variable `DTRACK_URL` and the secret `DTRACK_API_KEY` are set (#233, [docs/sbom.md](docs/sbom.md)). Inputs `supplier`, `version` (required), `sbom-path`, `artefact-path`, `vex-path`, `vex-trust` (default `review`), `dtrack-parent` (default `Suppliers`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`), `timeout-minutes` (default 30), `actions-ref` (required, #282: pin to the same SHA). Secret `DTRACK_API_KEY` (optional). Outputs `component-count`, `unidentified-count`, `uploaded`. Caller grants `contents: read` |
| Pipeline and Platform Posture | [`pipeline-posture.yml`](.github/workflows/pipeline-posture.yml) | `workflow_call` | Reusable weekly poutine scan of pipeline definitions (this repository or the whole org), optional Legitify scan of platform settings (off by default, unmaintained); SARIF to the Security tab; report-only by default (#234). Inputs: `scope`, `run-legitify`, `fail-on-severity` (default `none`; poutine error = high, warning = medium, note = low), `poutine-version`, `sarif-upload`, `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `60`), `actions-ref` (required, #282: pin to the same SHA as the workflow). Secret: `POSTURE_TOKEN`. Output: `error-count` |
| End-of-Life Check | [`eol-check.yml`](.github/workflows/eol-check.yml) | `workflow_call` | Reusable endoflife.date check (meant for a quarterly schedule): detects Python, Node.js, Go, Dockerfile base-image and `.tool-versions` versions; a runtime past end of life opens or updates one issue in a private repo (`security-finding`, `sla:high` in production, `end-of-life`), one within `warn-days` is a warning (#230). Inputs: `products`, `working-directory`, `warn-days` (default `90`), `production` (default `true`), `open-issues` (default `true`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `15`), `actions-ref` (pin to the same SHA as the workflow). Outputs: `eol-count`, `warn-count`, `unknown-count` |
| Malicious Package Check | [`malicious-package-check.yml`](.github/workflows/malicious-package-check.yml) | `workflow_call` | Reusable GuardDog gate: reads each package the lockfiles pin (only those added or changed on a PR) and blocks install hooks, obfuscated payloads, exfiltration and typosquats that no advisory feed lists yet; reviewed allowlist; optional `.vsix` scan; SARIF to the Security tab (#229). Inputs: `ecosystems`, `working-directory`, `fail-on-severity` (default `high`), `allowlist-path`, `vsix-paths`, `sarif-upload` (default `true`), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `timeout-minutes` (default `30`), `actions-ref` (pin to the same SHA as the workflow). `name` (tells several calls from one caller apart: concurrency group and SARIF category). Outputs: `blocking-count`, `flagged-count`, `error-count` |
| Container Scan | [`container-scan.yml`](.github/workflows/container-scan.yml) | `workflow_call` | Reusable trivy gate — OS and language-package CVEs plus embedded secrets in a built image (registry ref or `docker save` artifact); SARIF to Security tab; blocks on `fail-on-severity` (CVSS, shared `severity-gate`) and on any secret. Inputs: `image-ref` or `image-artifact` (+ `image-tar`, default `image.tar`), `scanners` (default `vuln,secret`), `fail-on-severity` (default `critical`), `ignore-unfixed` (default `false`), `trivyignore-path` (default `.trivyignore`), `sarif-upload` (default `true`), `sarif-category` (default `trivy-image`), `vex-artifact`, `registry` and `registry-username` with secret `registry-password`. Outputs `max-severity`, `max-score`, `secret-count`, `vex-suppressed-count`. `runs-on` defaults to Blacksmith x64 (x64 only; use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Dependency Scan (App) | [`dep-scan-app.yml`](.github/workflows/dep-scan-app.yml) | `workflow_call` | Reusable osv-scanner gate — scans all lockfiles against the OSV database; blocks on `fail-on-severity` and, with `fail-on-malicious` (default `true`), on any `MAL-*` advisory; SARIF to Security tab; `runs-on` defaults to Blacksmith x64 (#5); `defectdojo: true` (with the optional `DEFECTDOJO_URL` / `DEFECTDOJO_TOKEN` secrets) re-imports the findings the gate read into DefectDojo from default-branch runs |
| SBOM Generate | [`sbom-generate.yml`](.github/workflows/sbom-generate.yml) | `workflow_call` | Reusable syft build step — generates CycloneDX and SPDX SBOMs, uploads them as a workflow artefact, attaches them to the GitHub release on `release` events; `runs-on` defaults to Blacksmith x64 (#62) |
| SBOM Scan | [`sbom-scan.yml`](.github/workflows/sbom-scan.yml) | `workflow_call` | Reusable grype gate — downloads the SBOM artefact, matches it against the vulnerability database, blocks at or above `fail-on-severity` via the shared severity gate, uploads SARIF to the Security tab; `runs-on` defaults to Blacksmith x64 (#63) |
| SAST Pre-commit | [`sast-precommit.yml`](.github/workflows/sast-precommit.yml) | `workflow_call` | Reusable semgrep gate — fast pattern-based SAST for any language via registry packs, or Opengrep with pinned GitLab sast-rules (`engine: opengrep`, #314); inline PR annotations; SARIF to Security tab; blocks on `fail-on-severity`. Outputs `max-severity`, `error-count`. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| LLM Diff Review | [`sast-llm-review.yml`](.github/workflows/sast-llm-review.yml) | `workflow_call` (from `pull_request`) | Non-gating security review of a same-repository PR's changed files by Claude; posts `COMMENT` reviews on the changed lines from a separate job without the key; advisory, do not make it a required check (#181). Inputs: `model` (default `claude-haiku-5-5`), `custom-instructions-path` (default `.github/llm-review.md`, read from the base commit), `max-findings` (default 10), `max-diff-chars` (default 150000), `artifact-name` (default `llm-review-findings`; one per call in a run), `environment` (default `llm-review`: its `LLM_API_KEY` secret wins), `require-key` (default `false`), `runs-on` (default Blacksmith x64), `timeout-minutes` (default 15), `actions-ref` (required). Secret `LLM_API_KEY` (Anthropic). Outputs `status`, `findings-count`. See [LLM Diff Review](#llm-diff-review) |
| SAST Scan | [`sast-scan.yml`](.github/workflows/sast-scan.yml) | `workflow_call` | Reusable CodeQL gate — data-flow and taint analysis, one job per language, auto-detected; alerts to Code Scanning; blocks on `fail-on-severity` via the SARIF. Outputs `max-severity` and per-severity counts; fails closed when an analysis fails or produces no SARIF. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| VEX | [`vex.yml`](.github/workflows/vex.yml) | `workflow_call` | Reusable VEX publisher: checks the reviewed OpenVEX statements under `vex/`, merges them into `vex.openvex.json`, writes a CycloneDX VEX copy for Dependency-Track, uploads both as an artefact and attaches them to the release beside the SBOM; `sbom-scan.yml` takes the artefact as `vex-artifact` (#232) |
| Build Provenance | [`build-provenance.yml`](.github/workflows/build-provenance.yml) | `workflow_call` | Reusable release step (#64) — signed SLSA build provenance (Build L2) for release files or an image digest via GitHub artifact attestations, plus an optional SBOM attestation; verified at deploy with `gh attestation verify` |
| Test (Python) | [`test-python.yml`](.github/workflows/test-python.yml) | `workflow_call` | Reusable pytest gate — fails on failed tests or line coverage below the threshold; defines the per-runtime test contract. See [Test (Python)](#test-python) |
| Test (Node) | [`test-node.yml`](.github/workflows/test-node.yml) | `workflow_call` | Reusable vitest / jest gate with the same contract. See [Test (Node)](#test-node) |
| Test (Go) | [`test-go.yml`](.github/workflows/test-go.yml) | `workflow_call` | Reusable `go test -race` gate with the same contract. See [Test (Go)](#test-go) |
| K8s Policy | [`k8s-policy.yml`](.github/workflows/k8s-policy.yml) | `workflow_call` | Reusable conftest gate — renders Helm charts / Kustomize overlays and enforces Sparkgeo org policy (approved registries, pinned images, resource requests/limits, non-root, no privileged) with the bundled Rego, plus the [tagging standard](#tagging-standard) as required labels (`require-tags`); blocks on `fail-on-severity` (a deny is `high`, a warn `medium`), on a render failure, or when nothing was found; outputs `deny-count`, `warn-count`; `runs-on` defaults to Blacksmith x64 (x64 or arm64); `actions-ref` is required: pin it to the same SHA as the workflow (#77, #282) |
| K8s Scan | [`k8s-scan.yml`](.github/workflows/k8s-scan.yml) | `workflow_call` | Reusable trivy gate for Helm charts and Kustomize overlays — Kubernetes misconfigurations, secrets, and CVEs in every image the rendered manifests reference (CVSS-gated by `severity-gate`); SARIF to Code Scanning. Fails closed on render, scan or image-pull failures. Outputs `max-severity`, `critical-count`, `high-count`, `medium-count`, `low-count` (misconfigurations), `secret-count`, `image-max-severity`. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Container Lint | [`container-lint.yml`](.github/workflows/container-lint.yml) | `workflow_call` | Reusable hadolint gate — Dockerfile best practices and shellcheck on `RUN`, inline PR annotations, SARIF to Security tab; blocks on `fail-on-severity` and on any base image not pinned by digest. Outputs `finding-count`, `unpinned-count`. `runs-on` defaults to Blacksmith x64 (arm64 works too; use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Container Sign | [`container-sign.yml`](.github/workflows/container-sign.yml) | `workflow_call` | Reusable cosign step — signs a pushed image digest keylessly (certificate identity: `container-sign.yml@<ref>`; the caller's repository and ref are certificate claims); signature stored in the registry. `runs-on` defaults to Blacksmith x64 (use `ubuntu-latest` without the Blacksmith app); `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Container Verify | [`container-verify.yml`](.github/workflows/container-verify.yml) | `workflow_call` | Reusable cosign pre-deploy gate — blocks unless the image digest carries a signature from the expected workflow identity, repository (`source-repository`, required) and ref (`source-ref`). Output `identity` (empty for bundle-format signatures). `runs-on` defaults to Blacksmith x64; `actions-ref` is required: pin it to the same SHA as the workflow (#282) |
| Sigma Lint | [`sigma-lint.yml`](.github/workflows/sigma-lint.yml) | `workflow_call` | Reusable gate for detection as code: `sigma check` on the rules, one test case per rule (technique, source, expect), conversion to the SIEM backend (splunk, lucene/esql for Elastic, opensearch_lucene, kusto, secops, loki, ...) as `<rule id>.txt`, uploaded as `artifact-name` (default `sigma-<backend>`) on a push to the default branch. Outputs `rule-count`, `converted-count`, `missing-test-count`, `error-count` (#177) |
| Stratus Red Team | [`stratus-red-team.yml`](.github/workflows/stratus-red-team.yml) | `workflow_call` | Cloud technique emulation against a sandbox account, for a weekly schedule and after the staging deploy: account guard, pinned checksum-verified Stratus binary, alert check per technique, `always()` clean-up, `validation-results.json` artefact, one `validation:miss` issue per missed technique. Outputs `detected-count`, `prevented-count`, `logged-count`, `missed-count`, `error-count` (#178) |
| Falco Rules Lint | [`falco-rules-lint.yml`](.github/workflows/falco-rules-lint.yml) | `workflow_call` | Reusable PR gate for runtime-sensor rules — `falco --validate` on custom Falco rules, or kubeconform + no-enforcement check on Tetragon TracingPolicies |
| Falco Deploy | [`falco-deploy.yml`](.github/workflows/falco-deploy.yml) | `workflow_call` | Reusable EKS deploy of the runtime sensor (Falco, or Tetragon) with the repo's custom rules; lints first; OIDC auth; one run per cluster at a time. Inputs: `cluster-name`, `aws-role-arn`, `aws-region` (required), `sensor`, `rules-dir`, `falco-chart-version`/`-sha256`, `tetragon-chart-version`/`-sha256`, `falco-image` (lint image; change it with the chart), `allow-enforcement` (default `false`), `extra-values`, `sidekick-webhook`, `runs-on`, `actions-ref` (required: the 40-character SHA you pinned the workflow to). The role needs `eks:DescribeCluster` and an EKS access entry that can install DaemonSets, namespaces and cluster-scoped resources (in practice `AmazonEKSClusterAdminPolicy`); scope its OIDC trust to the platform repo's main branch |
| LLM Adversarial Tests (DeepTeam) | [`llm-test-deepteam.yml`](.github/workflows/llm-test-deepteam.yml) | `workflow_call` (from `pull_request`) | Reusable per-PR adversarial tests for an LLM-backed service: runs the caller's DeepTeam suite (default `tests/adversarial`) through the pytest composite, with the same JUnit reporting as `test-python.yml`; Claude writes and judges the attacks; advisory: unsafe replies never fail the job, do not make it a required check; bad inputs, a public repository and a suite that did not run do fail it (#106). Inputs: `working-directory`, `test-path`, `owasp-categories` (default `LLM_01 LLM_02 LLM_06 LLM_07`; empty: all ten), `attacks-per-type` (default 1), `model` (default `claude-haiku-5-5`), `model-cost-per-input-token`, `model-cost-per-output-token`, `environment` (default `deepteam`: its `LLM_API_KEY` secret wins), `allow-public-repo` (default `false`: deepteam prints the service's replies to the log), `require-key` (default `false`: skips with a warning without the key; fork PRs always skip), `runtime-version`, `install-command`, `extra-args`, `artifact-name`, `runs-on` (default Blacksmith x64; `ubuntu-latest` without the Blacksmith app), `timeout-minutes` (default 30), `actions-ref` (required). Secrets `LLM_API_KEY` (Anthropic), `MODEL_API_KEY` (optional, for the service). Outputs `ran`, `tests-total`, `tests-failed`, `judged`, `unsafe`, `errored`. Guide: [docs/llm-testing.md](docs/llm-testing.md) |
| LLM Red Team (PyRIT) | [`llm-redteam-pyrit.yml`](.github/workflows/llm-redteam-pyrit.yml) | `workflow_call` (from `release` or `workflow_dispatch`) | Reusable pre-release multi-turn red team campaign: runs the caller's PyRIT campaign script (one Crescendo attack per objective) in a job bound to an `environment` with required reviewers, and reports achieved objectives against `max-achieved`; Claude attacks and scores through Anthropic's OpenAI-compatible endpoint; advisory: an achieved objective never fails the job; the conversation log and scored results are kept 90 days (#107). Inputs: `campaign` (required), `target-config` (required), `working-directory`, `max-achieved` (default 0), `max-turns` (default 5), `model` (default `claude-haiku-5-5`), `model-base-url` (default `https://api.anthropic.com/v1/`; the Step 26 gateway later), `environment` (default `pyrit`), `require-key`, `allow-public-repo` (default `false`), `python-version` (default 3.12), `install-command` (default `pip install --no-deps --require-hashes -r requirements.txt`), `artifact-name`, `retention-days` (default 90), `runs-on`, `timeout-minutes` (default 60). Secrets `LLM_API_KEY` (Anthropic), `TARGET_API_KEY` (optional). Outputs `ran`, `objectives`, `achieved`, `errored`, `passed` (false when an objective was achieved beyond `max-achieved`, errored or ended undetermined). Guide: [docs/llm-testing.md](docs/llm-testing.md#pyrit-pre-release-campaign) |
| LLM Scan (garak) | [`garak-scan.yml`](.github/workflows/garak-scan.yml) | `workflow_call` (call on a schedule) | Reusable nightly garak scan of a staging LLM endpoint — refuses production hosts, hit rate per probe in the summary, reports as an artefact, tracking issue per target when a probe exceeds `max-hit-rate`; fails when no probe evaluated anything (#105). Inputs: `target-config` (required), `target-type` (default `rest`), `target-name`, `probes`, `generations`, `max-hit-rate` (default `0.1`), `production-pattern`, `timeout-minutes` (default `120`), `retention-days` (default `30`), `allow-public-repo` (default `false`: refuses a public repository; the tracking issue is filed only in a private one), `runs-on` (default `blacksmith-2vcpu-ubuntu-2404`; `ubuntu-latest` without Blacksmith), `actions-ref` (required: pin it to the same SHA as the workflow, #282). Secret `TARGET_API_KEY`, exposed to garak only as the target generator's key variable. Caller grants `contents: read`, `issues: write`; the issue is written from a separate job that runs no garak code |
| Runtime Scanners Deploy | [`runtime-scanners-deploy.yml`](.github/workflows/runtime-scanners-deploy.yml) | `workflow_call` | Reusable EKS deploy of Trivy Operator and the Kubescape operator with relevancy on; charts pinned by version and SHA-256; OIDC auth; `--atomic` helm upgrades, one deploy per cluster at a time. Inputs: `cluster-name`, `aws-role-arn`, `aws-region` (required), chart `-version`/`-sha256` pairs, `exclude-namespaces`, `namespace-labels`, `timeout` (default `10m`), `runs-on` (default Blacksmith x64), `actions-ref` (required: the 40-character SHA you pinned the workflow to). Values files are not taken: call the `runtime-scanners` composite from your own job for those |
| Runtime Relevance Export | [`runtime-relevance-export.yml`](.github/workflows/runtime-relevance-export.yml) | `workflow_call` (call daily) | Exports which CVEs sit in packages the running workloads load as `runtime-relevance.json`; artifact plus a rolling `runtime-relevance-latest` release (asset replaced in place). Refuses a public repository unless `allow-public-repo: true`: the export is a map of unpatched CVEs in the cluster. Inputs: `cluster-name`, `aws-role-arn`, `aws-region` (required), `publish-release` (default `true`), `allow-public-repo` (default `false`), `runs-on` (default Blacksmith x64), `actions-ref` (required: the 40-character SHA you pinned the workflow to) |

## Composite Actions

Drop these into any job with a `uses:` step. Pin to a full commit SHA for supply-chain safety.

```bash
# Find the SHA to pin to
gh api repos/sparkgeo/github-actions/commits/main --jq '.sha'
```

| Action | Path | Purpose | Inputs |
|---|---|---|---|
| GitHub Actionlint | [`github-actionlint`](.github/actions/github-actionlint/action.yml) | Lints workflow and action YAML files using actionlint via reviewdog; posts findings as workflow annotations | None |
| Zizmor | [`zizmor`](.github/actions/zizmor/action.yml) | Runs zizmor static security analysis against workflow and action YAML files; uploads findings as SARIF to the Security tab | None |
| OpenSSF Scorecard | [`scorecard`](.github/actions/scorecard/action.yml) | Runs OpenSSF Scorecard checks; uploads SARIF to the Security tab | `publish_results` (default: `false` — always fails with HTTP 400 if set to `true`; see action description) |
| Dependency Review | [`dependency-review`](.github/actions/dependency-review/action.yml) | Blocks PRs introducing dependencies with known vulnerabilities, non-permitted licenses, or no detectable licence (GitHub Actions pins excepted); posts a summary comment (a dependency with no detectable licence is listed in the job summary instead). An empty `allow-licenses` means the policy's allowed class, so the licence check cannot be turned off by accident. Also supports non-PR invocation via `base-ref`/`head-ref`. | `fail-on-severity` (default: `high`; `critical|high|medium|low|none`, see [gate policy](docs/gate-policy.md)), `allow-licenses` (default: `""`, the allowed class of [`docs/license-policy.md`](docs/license-policy.md)), `allow-with-notice` (default: `false`; adds the allowed-with-notice class), `allow-dependencies-licenses` (default: `""`; purls exempt from the licence check), `allow-ghsas` (default: `""`; GHSA ids the vulnerability check skips, for dependencies vulnerable on purpose such as test fixtures; say why next to each), `comment-summary-in-pr` (default: `on-failure`), `base-ref` (default: `""`), `head-ref` (default: `""`) |
| Egress Filter | [`egress-filter`](.github/actions/egress-filter/action.yml) | Filters the job's outbound connections with [field-cage](https://github.com/takihito/field-cage) (eBPF, covers Docker containers too); audit mode logs them, block mode refuses hosts outside the allowlist. A post step stops the agent and lists out-of-list destinations in the job summary. Meant to replace `harden-runner`, which does nothing on Blacksmith runners (#306). Linux x64/arm64 with passwordless sudo | `egress-policy` (default: `audit`; `audit|block`), `allowed-endpoints` (default: `""`; harden-runner's `host:port` format, ports not enforced) |
| Storage Optimizer | [`storage-optimizer`](.github/actions/storage-optimizer/action.yml) | Frees disk space on GitHub-hosted runners by removing unused toolchains (JDK, .NET, Swift, Android SDK, etc.) and pruning Docker | None |
| Terramate + OpenTofu Setup | [`terramate-opentofu-setup`](.github/actions/terramate-opentofu-setup/action.yml) | Installs Terramate and OpenTofu, validates generated files are up to date, initialises changed stacks, and lists changed stacks | `opentofu_version` (default: `1.10.0`), `terramate_version` (default: `0.14.7`; `latest` is not accepted), `terramate_sha256` (only for another version) |
| AWS OIDC Auth | [`aws-oidc-auth`](.github/actions/aws-oidc-auth/action.yml) | Assumes an IAM role via GitHub OIDC — no static credentials stored; enforces traceable session name `{repo}-{run_id}` | `role-arn` (required), `aws-region` (required), `role-session-name` (default: `{repo}-{run_id}`), `role-duration-seconds` (default 3600) |
| GCP OIDC Auth | [`gcp-oidc-auth`](.github/actions/gcp-oidc-auth/action.yml) | Impersonates a GCP service account through Workload Identity Federation — no service account key stored; audit logs record the job's `sub` (repo plus branch or environment); the action's own STS exchange also carries the request reason `{owner/repo}-{run_id}` | `workload-identity-provider` (required), `service-account` (required), `project-id` (default: the project in the service account email), `token-format` (default: `""`; `access_token` adds the `access-token` output), `request-reason` (default: `{owner/repo}-{run_id}`) |
| Gitleaks Secret Scan | [`gitleaks`](.github/actions/gitleaks/action.yml) | Pattern-based secret detection; hard-fails on any match. Scans the PR commit range on `pull_request`, else the full git history. Installs a hash-pinned Gitleaks binary (no paid license) | `version` (default: `8.30.1`), `version-sha256` (only for another version), `config-path` (default: `.gitleaks.toml`), `extra-config` (default: `""`; extra rule file merged on top, e.g. the bundled `policies/pii/gitleaks-pii.toml`), `fail-on-finding` (default: `true`) |
| TruffleHog Verified Scan | [`trufflehog`](.github/actions/trufflehog/action.yml) | Verified active-secret detection; hard-fails on verified secrets, unverified matches are warnings. Converts findings to SARIF and uploads to the Security tab. Installs a hash-pinned TruffleHog binary | `version` (default: `3.95.5`), `version-sha256` (only for another version), `only-verified` (default: `true`), `sarif-upload` (default: `true`); output `sarif` (findings file path, also set when the gate fails) |
| Pre-commit | [`pre-commit`](.github/actions/pre-commit/action.yml) | Runs the consuming repo's `.pre-commit-config.yaml` hooks; changed files on PRs, all files otherwise. Language-agnostic | `version` (default: `4.6.0`), `config-path` (default: `.pre-commit-config.yaml`), `from-ref`/`to-ref` (default: PR base/head) |
| Registry Config | [`registry-config`](.github/actions/registry-config/action.yml) | Points npm, pip/uv, Go and the Docker daemon at the org proxy registry by writing user-level config (`~/.npmrc`, `pip.conf`, `uv.toml`, go env, `daemon.json`); returns `hf-endpoint` for model pulls. Every input empty is a no-op. See [proxy registry](docs/dependency-management.md#proxy-registry) | `npm-url`, `pypi-url`, `go-url`, `docker-mirror`, `hf-url` (all default: `""`; pass the `REGISTRY_*` org variables) |
| TFLint | [`tflint`](.github/actions/tflint/action.yml) | Recursive Terraform/OpenTofu lint; provider rule sets via consuming-repo `.tflint.hcl`; inline PR annotations. Installs a hash-pinned tflint binary | `version` (default: `0.63.1`), `version-sha256` (only for another version), `directory` (default: `.`), `fail-on-severity` (default: `high`; see [gate policy](docs/gate-policy.md)), `minimum-failure-severity` (deprecated alias, default: `""`), `require-tags` (default: `true`), `tags-provider` (default: `aws`) |
| Checkov | [`checkov`](.github/actions/checkov/action.yml) | IaC misconfiguration scan (Terraform, OpenTofu, CloudFormation, Kubernetes, Helm, …); PR annotations + SARIF; gate per `fail-on-severity`. Installs the pinned checkov release binary verified against a recorded sha256 (x86_64 only) | `version` (default: `3.3.25`), `version-sha256`, `directory` (default: `.`), `frameworks` (default: `terraform,terraform_json,cloudformation`), `fail-on-severity` (default: `high`), `skip-checks` (default: `""`), `download-external-modules` (default: `false`), `sarif-upload` (default: `true`), `sarif-category` (default: `checkov-<directory>`) |
| Kubeconform | [`kubeconform`](.github/actions/kubeconform/action.yml) | Renders Helm charts (`helm template`) and Kustomize overlays (`kustomize build`) and validates output against Kubernetes API schemas. Installs a hash-pinned kubeconform binary | `version` (default: `0.8.0`), `version-sha256` (only for another version), `charts-dir` (default: `charts`), `kustomize-dir` (default: `""`), `kubernetes-version` (default: `1.32.0`), `ignore-missing-schemas` (default: `false`) |
| ZAP Baseline | [`zap-baseline`](.github/actions/zap-baseline/action.yml) | Runs the digest-pinned ZAP image's `zap-baseline.py`, or `zap-full-scan.py` with `scan: full`, with `--network host` (localhost targets work); annotates every alert; gates on ZAP risk; the rules file IGNOREs, downgrades (PASS/INFO/WARN), forces (FAIL) or scopes (OUTOFSCOPE) single rules | `target-url` (required), `rules-file` (default: `""`), `fail-on-severity` (default: `high`), `spider-minutes` (default: `1`), `scan` (default: `baseline`; `full` adds active rules, staging only), `max-scan-minutes` (default: `20`, `full` only), `report-dir` (default: `zap-report`), `image` (default: ZAP 2.17.0 by digest). Outputs `high-count`, `medium-count`, `low-count`, `info-count`, `blocking-count`, `report-dir` |
| Nuclei | [`nuclei`](.github/actions/nuclei/action.yml) | Installs hash-pinned nuclei and a hash-pinned nuclei-templates release (cached by version); scans with rate limiting and interactsh off by default; SARIF upload; annotates and gates on severity | `target-url` (required), `templates` (default: `cves,misconfiguration,exposures`), `tags` (default: `""`), `fail-on-severity` (default: `high`), `rate-limit` (default: `50`), `concurrency` (default: `10`), `interactsh` (default: `false`), `headers` (default: `""`), `version` (default: `3.11.1`), `version-sha256` (only for another version), `templates-version` (default: `10.5.4`), `templates-sha256` (only for another version), `sarif-upload` (default: `true`), `scan` (default: `true`; `false` only installs nuclei and the templates) |
| ZAP API | [`zap-api`](.github/actions/zap-api/action.yml) | Runs `zap-api-scan.py` from the same pinned ZAP image against a definition (URL or repo path) with the server overridden to `target-url`; auth header passed by environment variable and scoped to the target host; reuses the baseline gate and rules-file semantics | `target-url` (required), `spec-url`, `spec-format` (default: `openapi`), `fail-on-severity` (default: `high`), `rules-file`, `auth-header`, `safe-mode` (default: `false`), `max-scan-minutes` (default: `20`), `report-dir` (default: `zap-api-report`), `image`. Outputs `high-count`, `medium-count`, `low-count`, `info-count`, `blocking-count`, `report-dir` |
| DAST Report | [`dast-report`](.github/actions/dast-report/action.yml) | Combines ZAP and nuclei results on the gate-policy scale (ZAP alerts through the zap-baseline rules file and target filter), fails when an expected result is missing, gates on `fail-on-severity`, and opens or updates the target's tracking issue in a private repository (comments when a new High or Critical appears); `guard.py` refuses production targets | `target-url` (required), `zap-reports`, `nuclei-results`, `rules-file`, `fail-on-severity` (default: `high`), `open-issues` (default: `true`), `github-token`. Outputs `high-count`, `critical-count`, `blocking-count`, `findings` |
| Strix | [`strix`](.github/actions/strix/action.yml) | Runs Strix 1.8.0 (hashed lock) against a target that passed the guard, with a digest-pinned sandbox on a Docker network whose egress is limited to the target (`egress.sh`), telemetry off and a fresh settings file; keeps only the report files, with the test password and key redacted, and writes `findings.json`, SARIF and the job summary (`report.py`); `issue.sh` files the tracking issue from a job without the key | `target-url` (required), `scan-mode`, `source-directory`, `model`, `llm-api-base`, `llm-api-key` (required), `test-user`, `test-password`, `max-budget-usd`, `run-minutes`, `image`, `fail-on-severity`, `install-command`. Outputs `total`, `confirmed`, `informational`, `blocking`, `status`, `report-dir` |
| Supplier SBOM | [`supplier-sbom`](.github/actions/supplier-sbom/action.yml) | SPDX to CycloneDX with hash-pinned syft, or an SBOM from a binary with cve-bin-tool (marked as generated by us); CycloneDX schema check; warns on components with no version or purl/CPE; optional Dependency-Track upload of the SBOM and a CycloneDX VEX | `supplier`, `version` (required), `sbom-path`, `artefact-path`, `vex-path`, `output-dir` (default: `supplier-sbom`), `dtrack-url`, `dtrack-api-key`, `dtrack-parent` (default: `Suppliers`), `vex-trust` (default: `review`), `syft-version` (default: `1.54.1`), `syft-sha256` (only for another version). Outputs `sbom`, `component-count`, `unidentified-count`, `uploaded` |
| Pipeline Posture | [`pipeline-posture`](.github/actions/pipeline-posture/action.yml) | Installs hash-pinned poutine (and hash-pinned Legitify when enabled) from release binaries; `poutine analyze_local` or `analyze_org`; per-rule job summary naming the zizmor audit that covers the same flaw; SARIF under the categories `poutine` and `legitify` | `scope` (default: `repo`), `fail-on-severity` (default: `none`), `run-legitify` (default: `false`), `token` (default: `""`), `poutine-version` (default: `v1.1.6`), `poutine-sha256` (only for another version), `legitify-version` (default: `v1.0.11`), `legitify-sha256` (only for another version), `sarif-upload` (default: `true`) |
| End-of-Life Check | [`eol-check`](.github/actions/eol-check/action.yml) | Detects runtime versions from `.python-version`, `pyproject.toml` `requires-python`, `.nvmrc`, `package.json` `engines.node`, `go.mod` `go`, Dockerfile `FROM` tags and `.tool-versions`; compares each with its endoflife.date cycle; retries, caches responses and fails open when the API is unreachable; opens or updates one issue per end-of-life cycle (private repos only) | `working-directory` (default: `.`), `products` (default: `""`), `warn-days` (default: `90`), `production` (default: `true`), `open-issues` (default: `true`), `github-token` (default: `github.token`) |
| GuardDog | [`guarddog`](.github/actions/guarddog/action.yml) | Lists the exact versions pinned by `requirements*.txt`, `poetry.lock`, `uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and `go.mod` (only the changed ones when `base-sha` is set), runs `guarddog <ecosystem> verify` on them and on any `.vsix` files, gates on GuardDog's package label against a reviewed allowlist, writes SARIF with allowlisted findings suppressed. GuardDog comes from the hash-locked `requirements.txt`. Skips the install when nothing changed | `ecosystems` (default: `pypi,npm,go`), `working-directory` (default: `.`), `base-sha` (default: `""`, verify everything), `fail-on-severity` (default: `high`), `allowlist-path` (default: `.guarddog-allowlist.yml`), `vsix-paths` (default: `""`), `sarif-upload` (default: `true`), `sarif-category` (default: `guarddog`) |
| AI Inventory | [`ai-inventory`](.github/actions/ai-inventory/action.yml) | Matches agent configuration files against the pattern list, parses the inventory table, fails on an uncovered file, a file a retired row still matches, a catch-all row, or a row missing owner, class, risk tier, lifecycle state or kill switch; job summary with a row template | `root` (default: `.`), `inventory-path` (default: `docs/ai-agents.md`), `patterns-file` (default: bundled list), `extra-patterns`, `exclude` (default: `.git,node_modules`; the `.sparkgeo-*` checkouts are always excluded). Outputs `file-count`, `row-count`, `error-count` |
| MCP Scan | [`mcp-scan`](.github/actions/mcp-scan/action.yml) | Pre-checks the MCP config files against the allowlist before anything starts, then runs `snyk-agent-scan inspect` (hash-locked install) over them, hashes each server's instructions and tool, prompt and resource descriptions and each skill folder, fails on an unknown or unpinned server, a changed hash, or (with `local-only: false`) a Snyk risk score at or above `fail-on`; job summary and annotations | `config-paths` (empty: auto-detect), `allowlist` (default: bundled), `lock-file` (default: `.mcp-scan.lock`), `update-lock`, `local-only` (default: `true`), `fail-on` (empty: `high`), `skills`, `server-timeout`, `snyk-token` (required with `local-only: false`) |
| Model Scan | [`modelscan`](.github/actions/modelscan/action.yml) | Runs modelscan over the given paths, hashes every model file and SavedModel directory, fails on findings at or above `fail-on-severity`, on a manifest entry without a hash or with a wrong one, on a failed signature, on an unscanned model in a format that runs code on load, or (with `require-signature`) on an unsigned model; installs modelscan and model-signing from a hash lock and ignores a repository `modelscan-settings.toml`; writes the ML-BOM; job summary and annotations | `paths`, `fail-on-severity` (default: `high`), `mlbom` (default: `true`), `mlbom-path` (default: `sbom/mlbom.cdx.json`), `manifest` (default: `models.json`), `verify-signature` (`none`/`sigstore`/`key`), `require-signature`, `signature-identity`, `signature-identity-provider`, `public-key`, `signature-suffix`, `inventory-path`, `lock-file`, `tensorflow` (default: `false`) |
| Helm/Kustomize Trivy Scan | [`k8s-scan`](.github/actions/k8s-scan/action.yml) | PR scan gate for deployment packages: trivy Kubernetes misconfiguration checks on Helm charts (inline template annotations) and rendered Kustomize overlays, secrets in chart sources and rendered overlays, and CVEs in every image the rendered manifests reference (gated on CVSS by the shared `severity-gate`). Fails closed on render, scan or image-pull failures. Checksum-verified trivy binary, cached DB, SARIF upload | `version` (default: `0.75.0`), `version-sha256` (change with `version`), `charts-dir` (default: `charts`), `kustomize-dir` (default: `""`), `fail-on-severity` (default: `high`), `scan-images` (default: `true`), `ignore-unfixed` (default: `false`), `trivyignore-path` (default: `.trivyignore`), `sarif-upload` (default: `true`), `sarif-category` (default: `trivy-k8s`) |
| OSV-Scanner | [`osv-scanner`](.github/actions/osv-scanner/action.yml) | Scans lockfiles against the OSV database; job-level annotations + SARIF; fails at/above the CVSS threshold. Installs a hash-pinned osv-scanner binary (x64 or arm64) | `version` (default: `2.4.0`), `version-sha256` (only for another version), `directory` (default: `.`), `fail-on-severity` (default: `critical`), `fail-on-malicious` (default: `true`), `sarif-upload` (default: `true`), `gate` (default: `true`; `false` leaves gating to the caller via the `json` output); outputs `json`, `scanned` (`false` when no package sources were found) |
| Severity Gate | [`severity-gate`](.github/actions/severity-gate/action.yml) | Shared pass/fail gate for scanners without a native threshold: reads a findings file, annotates per package, outputs `max-score`/`max-severity`, fails at/above `fail-on-severity`; for `osv-json`, any OpenSSF malicious-package (`MAL-*`) advisory fails unless `fail-on-malicious` is `false`. Vocabulary in [docs/gate-policy.md](docs/gate-policy.md) | `findings-file` (required), `format` (`osv-json` default, or `grype-json`), `fail-on-severity` (default: `critical`), `fail-on-malicious` (default: `true`) |
| EPSS/KEV Override | [`epss-kev-override`](.github/actions/epss-kev-override/action.yml) | Applies the plan's likelihood override to osv-scanner JSON before `severity-gate`: EPSS ≥ threshold, CISA KEV or NIST LEV ≥ 0.5 raises to critical; optional one-row downgrade (EPSS < 0.01, not on KEV, LEV < 0.1) and runtime-relevance drop (#179 export). Reads a `threat-feeds` snapshot, no network; records scores, snapshot tag and SSVC points per finding | `findings-file` (required), `feeds-dir` (required), `snapshot-tag`, `epss-threshold` (default: `0.10`), `kev` (default: `true`), `lev-threshold` (default: `0.5`), `epss-history`, `downgrade` (default: `false`), `runtime-relevance-file`, `runtime-relevance-max-age-days` (default: `3`) |
| Syft SBOM | [`syft`](.github/actions/syft/action.yml) | Generates a Software Bill of Materials (CycloneDX JSON, SPDX JSON) from a directory or an image reference; writes `sbom/sbom.cyclonedx.json` and `sbom/sbom.spdx.json`. Installs a hash-pinned syft binary (x64 or arm64) | `version` (default: `1.54.1`), `version-sha256` (only for another version), `target` (default: `.`), `formats` (default: `cyclonedx-json,spdx-json`), `output-dir` (default: `sbom`) |
| Grype SBOM Scan | [`grype`](.github/actions/grype/action.yml) | Matches an SBOM file against the grype vulnerability database; the shared `severity-gate` annotates each affected package and blocks at or above `fail-on-severity`; uploads SARIF. Installs a hash-pinned grype binary (x64 or arm64) | `version` (default: `0.122.1`), `version-sha256` (only for another version), `sbom` (default: `sbom/sbom.cyclonedx.json`), `fail-on-severity` (default: `critical`), `only-fixed` (default: `false`), `sarif-upload` (default: `true`), `sarif-category` (default: `grype`), `vex` (default: `""`; merged OpenVEX document whose not-affected matches drop out of the gate) |
| Trivy Package Scan | [`trivy`](.github/actions/trivy/action.yml) | Scans a directory of unpacked packages (Lambda deployment packages and layers) with `trivy rootfs`, which reads installed packages (`*.dist-info`, `node_modules`, jars); the shared `severity-gate` annotates each affected package and blocks at or above `fail-on-severity`; uploads SARIF. Installs the pinned trivy release verified against a recorded sha256 (x64 only) | `target` (required), `version` (default: `0.75.0`), `version-sha256`, `fail-on-severity` (default: `critical`), `sarif-upload` (default: `true`), `sarif-category` (default: `trivy`) |
| Trivy Image Scan | [`trivy-image`](.github/actions/trivy-image/action.yml) | Container image vulnerability and secret scan (`trivy image`); step-summary table, SARIF; the shared `severity-gate` annotates each affected package and blocks at or above `fail-on-severity`; a secret always blocks, even at `none`. Installs the pinned trivy release verified against a recorded sha256 (x64 only) | `version` (default: `0.75.0`), `version-sha256`, `image-ref`, `image-artifact`, `image-tar` (default: `image.tar`), `scanners` (default: `vuln,secret`; vuln and/or secret only), `fail-on-severity` (default: `critical`), `ignore-unfixed` (default: `false`), `trivyignore-path` (default: `.trivyignore`), `sarif-upload` (default: `true`), `sarif-category` (default: `trivy-image`), `registry`, `registry-username`, `registry-password` (default: `""`; login to that host only), `vex` (default: `""`; OpenVEX document whose not-affected findings are not gated) |
| VEX | [`vex`](.github/actions/vex/action.yml) | Checks OpenVEX statements (status, product, justification for `not_affected`, action statement for `affected`), flags statements whose packages are not in the SBOM, merges them with a hash-pinned vexctl and writes a CycloneDX VEX copy | `statements-dir` (default: `vex`), `sbom` (default: `sbom/sbom.cyclonedx.json`), `output-dir` (default: `vex-out`), `version` (default: `0.4.4`), `version-sha256` (only for another version) |
| Pytest Coverage Gate | [`pytest`](.github/actions/pytest/action.yml) | Runs pytest under coverage.py; fails on test failures or line coverage below the threshold. Inline annotations for failed tests, counts and coverage in the step summary, JUnit + coverage XML kept as an artifact. Detects uv.lock (checksum-verified uv, x64 or arm64), poetry.lock (poetry) or requirements*.txt (pip). Outputs `tests-total`, `tests-failed`, `tests-skipped`, `coverage-percent` | `working-directory` (default: `.`), `python-version` (default: `""` — `.python-version`, then `requires-python`, then `3.12`), `coverage-threshold` (default: `80`; `0` disables), `coverage-source` (default: `""`), `extra-args` (default: `""`), `install-command` (default: `""`), `artifact-name` (default: `pytest-results`), `uv-version` (default: `0.12.23`), `uv-sha256` / `uv-sha256-arm64` (defaults match `uv-version`), `poetry-version` (default: `2.5.1`) |
| Node Test Coverage Gate | [`node-test`](.github/actions/node-test/action.yml) | Runs vitest or jest (auto-detected from package.json) under coverage; fails on test failures or line coverage below the threshold. Inline annotations for failed tests, counts and coverage in the step summary, JUnit + cobertura XML kept as an artifact. Detects pnpm / yarn / npm from the lockfile and caches on it. Outputs `tests-total`, `tests-failed`, `tests-skipped`, `coverage-percent` | `working-directory` (default: `.`), `node-version` (default: `""` — `.nvmrc`, then `.node-version`, then `22`), `coverage-threshold` (default: `80`; `0` disables), `extra-args` (default: `""`), `install-command` (default: `""`), `test-command` (default: `""`), `pnpm-version` (default: `""`), `artifact-name` (default: `node-test-results`) |
| Go Test Coverage Gate | [`go-test`](.github/actions/go-test/action.yml) | Runs `go test -race -json -covermode=atomic -coverprofile`; fails on test failures or statement coverage below the threshold. Inline annotations at the failing `_test.go:N` line, counts and coverage in the step summary, JUnit (converted from the JSON stream) + coverprofile kept as an artifact. Module/build cache keyed on `go.sum` | `working-directory` (default: `.`), `go-version` (default: `""` — `go.mod`), `coverage-threshold` (default: `80`; `0` disables), `packages` (default: `./...`), `extra-args` (default: `""`), `race` (default: `true`), `artifact-name` (default: `go-test-results`) |
| Playwright E2E | [`playwright`](.github/actions/playwright/action.yml) | Runs `playwright test` with the `github`, `junit` and `blob` reporters: annotations per failure, counts in the summary and as outputs, HTML report, traces and videos uploaded on failure. Node and package manager from the lockfile; browsers cached on the installed `@playwright/test` version | `working-directory` (default: `.`), `target-url` (`BASE_URL`), `project`, `browsers` (default: `chromium`), `shard-index`/`shard-total`, `extra-args`, `node-version`, `install-command`, `pnpm-version`, `artifact-name` (default: `playwright`), `install-only` (install and stop, for `e2e-ai`). Outputs: `tests-total`, `tests-failed`, `tests-skipped`, `playwright-version`, `playwright-bin`, `out` |
| E2E AI | [`e2e-ai`](.github/actions/e2e-ai/action.yml) | Runs Stagehand specs (`mode: tests`, after `playwright` with `install-only`) or the exploratory sweep agent (`mode: sweep`) as a separate Linux user whose egress reaches only the target, the model, `allowed-hosts`, 127.0.0.0/8 and DNS; collects results, traces and the model's inference logs with the key and passwords removed; reports retries and cross-tenant reads | `mode` (required), `working-directory`, `playwright-bin`, `projects` (default `ai`), `target-url` (required), `model` (default `claude-haiku-5-5`), `model-base-url`, `allowed-hosts`, `llm-api-key` (required), `test-user`, `test-password`, `test-user-2`, `test-password-2`, `run-minutes` (default 30), `max-steps` (default 40), `sweep-prompt`, `artifact-name` (default `e2e-ai`), `retention-days` (default 7). Outputs: `total`, `flaky`, `failed`, `cross-tenant`, `cross-tenant-informational`, `completed`, `steps`, `exit-code`, `out` |
| K8s Policy | [`k8s-policy`](.github/actions/k8s-policy/action.yml) | Renders Helm charts / Kustomize overlays and evaluates them with conftest against the bundled org policy set ([`policies/`](.github/actions/k8s-policy/policies)); error annotations + job summary per violation. Installs a hash-pinned conftest binary | `version` (default: `0.71.1`), `version-sha256` (only for another version), `charts-dir` (default: `charts`), `kustomize-dir` (default: `""`), `policy-path` (default: `""`), `data-path` (default: `""`), `fail-on-severity` (default: `high`), `require-tags` (default: `true`). Outputs `deny-count`, `warn-count`. x64 and arm64 |
| Hadolint | [`hadolint`](.github/actions/hadolint/action.yml) | Dockerfile lint (hadolint rules, CIS practices, shellcheck on `RUN`) plus a digest-pin check on every `FROM`; annotations + SARIF; gate per `fail-on-severity`. Installs hadolint checked against a SHA-256 recorded in the action (Linux x64 or arm64). `sarif-upload` needs `security-events: write` on the job; set it to `false` without that | `version` (default: `2.15.1`), `version-sha256` (needed for a non-default version), `dockerfile-pattern` (default: `**/Dockerfile*,**/*.dockerfile`), `fail-on-severity` (default: `high`), `ignore-rules` (default: `""`), `require-digest-pin` (default: `true`), `sarif-upload` (default: `true`) |
| Semgrep | [`semgrep`](.github/actions/semgrep/action.yml) | Pattern-based SAST (semgrep registry packs or local rules); inline annotations, step-summary counts, SARIF; gate per `fail-on-severity`. Installed from PyPI with `--require-hashes` against a committed lock file | `engine` (default: `semgrep`; `opengrep` installs the pinned Opengrep binary and pinned GitLab sast-rules), `opengrep-version` (default: `2.1.0`), `opengrep-sha256` (default: `""`), `config` (default: `p/default`), `directory` (default: `.`), `fail-on-severity` (default: `high`), `exclude` (default: `""`), `python-version` (default: `3.12`), `sarif-upload` (default: `true`), `sarif-category` (default: `semgrep`); outputs `max-severity`, `error-count`, `critical-count`, `json`, `scanned`, `errors` |
| CodeQL Gate | [`codeql-gate`](.github/actions/codeql-gate/action.yml) | Turns `codeql-action/analyze` SARIF into a pass/fail check: inline annotations, step-summary counts, gate on each rule's `security-severity` | `sarif-dir` (required), `fail-on-severity` (default: `high`) |
| Infracost | [`infracost`](.github/actions/infracost/action.yml) | Hash-pinned Infracost with `breakdown`, `diff` (plus the `gate.py` threshold gate) and `comment` modes over per-stack plan JSON; `plan.sh` and `mkconfig.sh` next to it produce the plans and the config file | `mode` (required), `api-key`, `stacks-file`, `plans-dir`, `usage-file`, `compare-to`, `out-file`, `max-monthly-increase` (default: `0`), `max-percent-increase` (default: `0`), `pull-request`, `github-token`, `version` (default: `0.10.54`), `version-sha256` (only for another version) |
| Verification Map | [`verify-map`](.github/actions/verify-map/action.yml) | Validates `verify.yml` with jsonschema, maps the changed files, checks the PR body table, writes `verify-map.json` | `map-path` (default: `verify.yml`), `high-risk-globs`, `changed-list`, `pr-body-path`, `require-table` (default: `false`), `strict-high-risk` (default: `false`), `output-path` |
| DefectDojo Import | [`defectdojo-import`](.github/actions/defectdojo-import/action.yml) | Re-imports a findings file into DefectDojo (`reimport-scan`, product/engagement/test created on first use, deduplicated afterwards, missing findings closed, root-cause tags); skipped with a summary line when URL or token is empty. See [DefectDojo hand-off](docs/gate-policy.md#defectdojo-hand-off) | `file` (required), `scan-type` (required), `test-title` (one per tool and directory), `product` (default: repository name), `product-type` (default: `Sparkgeo`), `engagement` (default: `ci`), `environment` (default: `production`), `tags`, `minimum-severity` (default: `Info`), `close-old-findings` (default: `true`), `push-to-jira` (default: `false`), `url`, `token`; outputs `imported`, `test-id`, `created`, `closed`, `reactivated`, `untouched` |
| Threat Feeds | [`threat-feeds`](.github/actions/threat-feeds/action.yml) | Downloads the daily threat-intelligence snapshot from this repo's releases, checks each file against `SHA256SUMS` and the envelope `schema_version`, warns when stale, caches per snapshot; exposes `feeds-dir` with one JSON per feed. GitHub is the only egress | `feeds` (default: `kev,epss,feodo`), `ref` (default: `latest`), `repository` (default: `sparkgeo/github-actions`), `token` (default: `github.token`), `max-age-days` (default: `3`) |
| IOC Check | [`ioc-check`](.github/actions/ioc-check/action.yml) | Matches IPs, CIDRs, domains and URLs in source files against the threat-feeds snapshot; `c2-ip`, `c2-domain`, `malware-url` categories; malware URLs redacted to `<feed>#<id>`; inline annotations, `findings.json` and a markdown report | `feeds-dir` (required), `paths`, `exclude`, `base-sha` (files the PR changed since the merge base; check out with `fetch-depth: 0`), `block-on` (default: `""`, advisory), `output-dir` (default: `ioc-check`) |
| Dependency Reputation | [`dependency-reputation`](.github/actions/dependency-reputation/action.yml) | Diffs changed lockfiles (npm, pnpm, yarn, `requirements*.txt`, poetry, uv, `go.sum`, `Cargo.lock`) against `base-sha` and checks each added `package@version` on deps.dev: `MAL-*` advisories, Scorecard score and checks, latest release; responses cached per package across runs | `base-sha`, `ecosystems` (default: `npm,pypi,go,cargo`), `min-scorecard` (default: `0`), `max-age-days` (default: `365`), `fail-on-malicious` (default: `true`), `fail-on-unmaintained` (default: `false`), `exclude`, `cache-dir` (default: `$RUNNER_TEMP/deps-dev-cache`), `output-dir` |
| Asset Inventory | [`asset-inventory`](.github/actions/asset-inventory/action.yml) | One record per planned resource (id, type, stack, region, tags, missing required tags, source) from OpenTofu plan JSON or CDK templates, or a merge of earlier `inventory.json` files; Graphviz DOT and SVG (installs graphviz if missing) plus Mermaid grouped project, environment, owner; diff against a base inventory. Run it in the plan job. Never fails on findings | `stack` (required: `tofu`, `cdk` or `inventory`), `input-dir` (required), `required-tags`, `account`, `base-inventory`, `mermaid-max-nodes` (default: `60`), `svg` (default: `true`), `output-dir` |
| Asset Register | [`asset-register`](.github/actions/asset-register/action.yml) | Org-wide register from every repo's `asset-inventory-latest` release (`inventory.json` checked against `SHA256SUMS`): `assets.json`, `owners.md`, `unowned.md` (tag violations or a `team-*` owner outside the team list), `data-classes.md`, `high-value.md` (Step 40 target set), `kri.json` (Section 3 indicators with thresholds), Graphviz diagram, `SHA256SUMS`; flags inventories that lag their default branch, counts skipped repos. Run only in a private repo ([`docs/examples/asset-register-rollup.yml`](docs/examples/asset-register-rollup.yml)) | `org` + `token` (collect), `inventories-dir` (required), `teams-file` (default: bundled `policies/tags/teams.yml`, empty: team check off with a warning), `high-value-file` (format: [`docs/examples/high-value.json`](docs/examples/high-value.json)), `easm-findings` (EASM `findings.json`), `stale-days` (default: `7`), `svg` (default: `true`), `output-dir` (default: `register`) |
| Steampipe | [`steampipe`](.github/actions/steampipe/action.yml) | Installs a hash-pinned Steampipe binary (Linux x64 or arm64) and pinned plugins, writes the aws connection's regions, runs one SQL query against the live account with the ambient credentials and writes the JSON result | `version` (default: `2.4.7`), `version-sha256` (only for another version), `plugins` (default: `aws@1.34.0`; exact versions, each plugin's OCI digest checked before it runs), `plugin-digests` (`<plugin>@<version>=sha256:<digest>` for a plugin with no recorded digest), `aws-regions` (default: `*`), `query` (empty installs only), `output-file` |
| Prowler | [`prowler`](.github/actions/prowler/action.yml) | Runs one prowler cloud posture scan in the digest-pinned `prowlercloud/prowler` image with the job's AWS credentials; writes CSV, OCSF JSON, HTML and compliance CSV reports. `report.py` next to it gates on `fail-on-severity` and writes SARIF located per account, region and resource | `provider` (`aws`), `compliance` or `services` (not both; neither runs every check), `regions` (default: every enabled region), `output-dir`, `report-name`, `image` (default: prowler 5.53.0 by digest); output `ocsf` |
| Asset Drift | [`asset-drift`](.github/actions/asset-drift/action.yml) | Compares the steampipe rows of `aws_tagging_resource` with the register's `assets.json`: untagged, unmanaged (no record of that service and name), orphaned (a record of this account with no live resource) and unmatchable records, with capped report and annotations. Run only in a private repo ([`docs/examples/asset-drift.yml`](docs/examples/asset-drift.yml)). Never fails on findings; fails on an empty or unreadable query result | `live-file` (required), `register-file` (required), `account` (required), `required-tags` (default: the tagging standard), `output-dir` (default: `asset-drift`) |
| EASM Scan | [`easm`](.github/actions/easm/action.yml) | External attack-surface scan: checks the scope file, installs pinned and checksum-verified subfinder, dnsx, httpx, naabu, nuclei (pinned nuclei-templates commit) and hash-pinned dnstwist, probes only hosts under the scoped domains, and reconciles live hosts against the register: unknown assets, takeover candidates, nuclei matches, lookalike domains, retired candidates, the quarterly public-asset list. Records each tool's exit code; a failed tool marks the run degraded. Run only in a private repo ([`docs/examples/easm-scan.yml`](docs/examples/easm-scan.yml)); Linux x64 | `scope-file` (required), `allowed-domains` (required; from a protected variable, every scope domain must be under one), `register-file` (default: none), `output-dir` (default: `easm`), `unknown-threshold` (default: `3`), `rate-limit` (default: `50`) |
| Verify Python | [`verify-python`](.github/actions/verify-python/action.yml) | Census, CrossHair, mypy, properties, diffbehavior and mutmut over the changed Python files; writes the brief, `summary.json`, `gate.json` and `crosshair.sarif`. Runs the project's code: post the results from a separate job | `working-directory` (default: `.`), `changed-list`, `map-json`, `high-risk-globs`, `crosshair-per-path-timeout` (default: `3`), `crosshair-per-condition-timeout` (default: `45`), `strict-high-risk` (default: `false`), `tier` (default: `baseline`), `mutation-threshold` (default: `0`), `diffbehavior` (default: `false`), `base-ref`, `crosshair-budget` (default: `900`), `mutation-budget` (default: `600`), `output-dir`, `gate` (default: `true`) |
| Verify Go | [`verify-go`](.github/actions/verify-go/action.yml) | vet, staticcheck, nilaway, errcheck, fuzz-target coverage, per-PR fuzz, properties, corpus hygiene and gremlins over the changed packages; writes `go.json`, the brief, `summary.json`, `gate.json` and `crashers/` | `working-directory` (default: `.`), `go-version`, `changed-list`, `map-json`, `high-risk-globs`, `fuzz-time` (default: `45s`), `tier` (default: `baseline`), `mutation-threshold` (default: `0`), `output-dir`, `gate` (default: `true`) |
| Verify TypeScript | [`verify-ts`](.github/actions/verify-ts/action.yml) | tsc, ESLint, census, entry points, XState paths and Stryker over the changed TS/JS files with the project's own tools; writes `ts.json`, the brief, `summary.json` and `gate.json` | `working-directory` (default: `.`), `node-version` (default: `22`), `changed-list`, `map-json`, `high-risk-globs`, `strict-high-risk` (default: `false`), `tier` (default: `baseline`), `mutation-threshold` (default: `0`), `xstate-state-limit` (default: `500`), `output-dir`, `gate` (default: `true`) |
| Dafny | [`dafny`](.github/actions/dafny/action.yml) | Installs the pinned Dafny release, verifies every `.dfy` under a root with annotations, translates to py/go/js and checks drift against the committed output | `mode` (default: `both`), `verify-root` (default: `.`), `source-dir` (default: `verified/`), `targets` (default: `py,go,js`), `output-dirs`, `output-name` (default: `verified`), `dafny-version` (default: `4.11.0`), `dafny-sha256`, `verification-time-limit` (default: `60`), `output-dir`, `gate` (default: `true`) |
| Gobra | [`gobra`](.github/actions/gobra/action.yml) | Runs the pinned Gobra image per package with `--module`/`--include` from `go.mod`, annotates errors by category, writes `gobra.json`, the brief and `summary.json` | `working-directory` (default: `.`), `packages`, `map-json`, `gobra-image`, `java-xss` (default: `1g`), `java-xmx` (default: `4g`), `package-timeout-minutes` (default: `15`), `verify-timeout-minutes` (default: `45`), `backend` (default: `VSWITHSILICON`), `cache-dir` (default: `RUNNER_TEMP/gobra-cache`, outside the tree), `fail-on-unsupported` (default: `true`), `output-dir`, `gate` (default: `true`) |
| TLA+ | [`tlaplus`](.github/actions/tlaplus/action.yml) | TLC from a checksum-verified `tla2tools.jar` on a pinned Temurin JDK, optional Apalache; parses violations and traces | `specs-dir` (default: `specs/`), `specs-list`, `workers` (default: `auto`), `timeout-seconds` (default: `480`), `tla-version` (default: `1.7.4`), `tla-sha256`, `java-version` (default: `21`), `use-apalache` (default: `false`), `apalache-version` (default: `0.62.3`), `apalache-length` (default: `10`), `output-dir`, `gate` (default: `true`) |
| Alloy | [`alloy`](.github/actions/alloy/action.yml) | Alloy 6 CLI from the checksum-verified release; every `check` and `run`, with `expect` | `specs-dir` (default: `specs/`), `specs-list`, `alloy-version` (default: `6.2.0`), `alloy-sha256`, `timeout-seconds` (default: `480`), `output-dir`, `gate` (default: `true`) |
| Lean | [`lean`](.github/actions/lean/action.yml) | elan from the checksum-verified release, the project's toolchain, the Mathlib cache, `lake build --wfail`; annotates errors and `sorry` | `project-dir` (default: `proofs/`), `lean-toolchain`, `use-mathlib-cache` (default: `true`), `elan-version` (default: `4.2.4`), `elan-sha256`, `output-dir`, `gate` (default: `true`) |
| Kani | [`kani`](.github/actions/kani/action.yml) | Detects `kani::proof` in tracked `.rs` files, installs `kani-verifier` pinned, runs `cargo kani` per crate | `working-directory` (default: `.`), `kani-version` (default: `0.68.0`), `output-dir`, `gate` (default: `true`) |
| Cosign Sign / Verify | [`cosign`](.github/actions/cosign/action.yml) | Signs (`mode: sign`) or verifies (`mode: verify`) a container image digest with Sigstore keyless signing; rejects tag references. Installs cosign checked against a recorded sha256 (x64 only) | `version` (default: `3.1.6`), `version-sha256` (change with `version`), `mode` (required), `image` (required, digest reference), `certificate-identity-regexp` (default: `""`), `certificate-oidc-issuer` (default: `https://token.actions.githubusercontent.com`), `certificate-github-workflow-repository` (required for verify), `certificate-github-workflow-ref` (default: `""`) |
| k6 Load Test | [`k6`](.github/actions/k6/action.yml) | Runs a k6 script with `BASE_URL` set to `target-url`; fails when the script's thresholds are crossed; renders requests, p95, error rate, checks and every threshold into the job summary. Installs a k6 binary checked against a recorded sha256 (x64 only) | `version` (default: `2.4.0`), `version-sha256`, `script` (default: `tests/load/script.js`), `target-url` (required), `vus` and `duration` (default empty: the script's options apply), `extra-args` (whitespace-split), `summary-file` (default `$RUNNER_TEMP/k6-summary.json`); x64 Linux only. Outputs `thresholds-failed`, `thresholds-total`, `p95-ms`, `error-rate`, `requests`, `rps`, `summary-file` |
| govulncheck | [`govulncheck`](.github/actions/govulncheck/action.yml) | Installs the stable Go toolchain and a pinned govulncheck; classifies every advisory as reachable, imported or module-only from the JSON call traces; inline error annotation at the calling line for reachable ones, notice for imported ones; uploads govulncheck SARIF; fails on reachable advisories when `fail-on` is `reachable` | `working-directory` (default: `.`), `go-version` (default: `stable`; the toolchain that builds and runs govulncheck), `stdlib-version` (default: `""`, the `toolchain` line of go.mod, else its `go` line), `version` (default: `v1.9.0`), `fail-on` (default: `reachable`), `packages` (default: `./...`; split on whitespace), `sarif-upload` (default: `true`), `sarif-category` (default: `govulncheck`). A failed scan (module does not build, database unreachable) fails the step. Outputs `reachable-count`, `imported-count`, `module-count`, `report-file` |
| Sigma Lint | [`sigma-lint`](.github/actions/sigma-lint/action.yml) | Installs sigma-cli and the supported backends from a hash-locked `requirements.txt` into a virtualenv, runs `sigma check`, checks the per-rule test cases, converts every rule on its own (with filters, correlations with their rules) to `<rule id>.txt` and lists conversion failures, rules without a test case, rules per logsource product and rules not modified in `stale-days` in the job summary | `rules-dir` (default: `detections/rules`), `tests-dir` (default: `detections/tests`), `backend` (default: `none`), `pipeline`, `require-test-case` (default: `true`), `output-dir` (default: `converted`), `stale-days` (default: `365`), `exclude-validators` (default: `attacktag,d3_fendtag`) |
| Accessibility Scan | [`axe`](.github/actions/axe/action.yml) | Runs `@axe-core/cli` 4.13.0 from a hash-locked `package-lock.json` (`npm ci --ignore-scripts`) with the runner image's Chrome and ChromeDriver (`CHROMEWEBDRIVER`; GitHub-hosted ubuntu-24.04 and Blacksmith ubuntu-2404 have both) against `target-url` or a locally served `build-dir` for each path in `urls-file`. Every URL must answer 2xx and get a result, or the step fails in any mode. Writes `results.json` and `report.html`, annotates every failing element, fails on any violation unless report-only. Outputs `violation-count`, `element-count`, `page-count`, `output-dir`; needs `contents: read` | `target-url`, `build-dir` (default: `dist`), `spa-fallback` (default: `false`), `urls-file`, `tags` (default: `wcag2a,wcag2aa,wcag21aa`), `fail-on-violations` (default: `true`), `output-dir` (default: `a11y`), `load-delay`, `timeout` (default: `90`) |
| Fuzz | [`fuzz`](.github/actions/fuzz/action.yml) | Runs each fuzz target for the time box with the engine the caller installed, collects crash inputs into `crash-dir/<target>/`, annotates them and writes the summary and `report.json`; exit 1 on a crash or a target that did not run | `runtime` (python/go/rust), `targets`, `duration` (default: `10m`), `working-directory`, `corpus-dir` (default: `testdata/fuzz`), `crash-dir` (default: `fuzz-crashes`), `python` |
| Anonymise Fixtures | [`anonymise`](.github/actions/anonymise/action.yml) | Restores a dump into the digest-pinned anonymizer image with PostGIS, applies the anon rules with the geohash precision, fails on unlabelled text, JSON, array, date or time, or geometry columns, runs static masking, dumps without owners, privileges, labels, statistics or the anon extension; `masking.json` lists the masked, `NOT MASKED` and unlabelled columns and row counts | `dump-path`, `masking-rules` (default: `db/anon-rules.sql`), `geohash-precision` (default: `5`, 1-12), `fail-on-unlabelled` (default: `true`), `output-dir`, `database`, `image`, `postgis-package` (default: `postgresql-18-postgis-3`) |
| PII Scan | [`presidio`](.github/actions/presidio/action.yml) | Installs presidio-analyzer and spaCy from a hash-locked `requirements.txt` and the SHA-256-checked spaCy model wheel into a cached virtualenv, scans the changed (or all) files matching `include-globs` with the predefined and bundled custom recognizers, applies the allowlist, writes SARIF, annotations and a per-entity summary, fails on `block-entities` | `include-globs`, `entities`, `block-entities` (default: `CREDIT_CARD,US_SSN,CA_SIN,IBAN_CODE`), `score-threshold` (default: `0.7`), `model` (default: `en_core_web_sm`; or `en_core_web_lg`), `allowlist-path` (default: `.pii-allowlist.yml`), `recognizers-path`, `scope` (default: `changed`), `files-list` (a file of paths, workspace-relative or absolute, that replaces `scope`; empty is an error), `sarif-path` |
| PII Data Flow | [`privado`](.github/actions/privado/action.yml) | Runs the privado-core image (digest-pinned, offline, no upload) on `working-directory`, then `report.py` for the summary, the PR comment body and `report.json`, diffed against a baseline; fails when the scan fails, or with `fail-on-new-sinks` on a new third-party sink, destination or data-element flow | `working-directory` (default: `.`), `baseline`, `fail-on-new-sinks` (default: `false`), `allow-missing-baseline` (default: `false`), `extra-args`, `image` (default: `public.ecr.aws/privado/privado@sha256:349fdd5a01c01acb4b17c9db0df782c8ad2fb4d87b5940247720fc3cac8e7f15`, linux/amd64), `comment-path` |
| DSAR Test | [`dsar-test`](.github/actions/dsar-test/action.yml) | Seeds a subject and a bystander, runs the export and erase scripts, asserts coverage, erasure, no leakage of the bystander and referential integrity; writes the evidence bundle and `dsar-log.md` | `ropa-path` (default: `ropa.yml`), `activities`, `seed-command`, `export-command` (default: `scripts/dsar/export.sh`), `erase-command` (default: `scripts/dsar/erase.sh`), `output-dir`, `psql`. Reads `ropa.yml` with PyYAML from a hash-locked venv |
| RoPA Check | [`ropa`](.github/actions/ropa/action.yml) | Validates `ropa.yml` with jsonschema, checks completeness against `inventory.json` and the privado report, reports orphans and placeholders; summary, comment body, `ropa-report.json` | `ropa-path` (default: `ropa.yml`), `schema-path` (default: bundled), `inventory-path`, `privado-report-path`, `fail-on` (default: `missing`), `comment-path`, `output-path` |
| Retention Check | [`retention`](.github/actions/retention/action.yml) | Compares `retention.yml` with a plan JSON or CloudFormation template: policies `SPK_RET_1` to `SPK_RET_6` and `SPK_RES_1`; summary, comment body, `retention-report.json` | `retention-path` (default: `retention.yml`), `plan-json`, `template`, `manifest`, `region`, `name`, `fail-on` (default: `mismatch`), `comment-path`, `output-path` |
| Privacy Review Gate | [`privacy-review-gate`](.github/actions/privacy-review-gate/action.yml) | Reads the PR, its reviews, the privacy team and the privado-report artefact through the API, decides whether review is needed and whether it is complete, posts one updating comment | `privacy-paths`, `ropa-path`, `retention-path`, `privacy-owner` (default: `sparkgeo/privacy`), `privacy-reviewers`, `pia-link-pattern` (default: `docs/pia/`), `pia-heading`, `label` (default: `privacy-review`), `use-privado-signal` (default: `true`), `privado-name`, `token` (team read only), `comment` |
| cdk-nag | [`cdk-nag`](.github/actions/cdk-nag/action.yml) | Installs the app's dependencies (node or python), synthesises with `CDK_NAG=1` through a pinned `aws-cdk` CLI, reads `cdk.out/validation-report.json`, reports resilience violations and acknowledgements (flagging reasons under `min-reason-length`), writes the PR comment body to the `comment-body` output (post it from a separate job with [`cdk-nag/comment`](.github/actions/cdk-nag/comment/action.yml), as `dr-check-cdk.yml` does), gates on `strict-rules` | `working-directory` (default: `.`), `runtime` (default: `node`), `rules` (default: the policy file), `strict-rules` (default: `""`), `min-reason-length` (default: `20`), `cdk-version` (default: `2.1145.0`), `install` (default: `true`), `comment` (deprecated and ignored). Outputs `violation-count`, `acknowledged-count`, `weak-count`, `blocking-count`, `comment-body` |
| Sensor Rules Lint | [`sensor-rules-lint`](.github/actions/sensor-rules-lint/action.yml) | Validates Falco rules (`falco --validate` after the default rules, pinned image, no kernel driver) or Tetragon TracingPolicies (kubeconform against schemas from the v1.7.1 CRDs in `policies/tetragon/schemas`; enforcement actions fail) | `sensor` (default: `falco`), `rules-dir` (default: `.falco`), `falco-image`, `allow-enforcement` (default: `false`) |
| Runtime Sensor | [`runtime-sensor`](.github/actions/runtime-sensor/action.yml) | Installs or upgrades Falco (chart 9.2.0, modern eBPF, custom rules, optional falcosidekick webhook) or Tetragon (chart 1.7.1, TracingPolicies applied) into the current kubectl context; charts pinned by SHA-256; `helm --atomic`; Tetragon applies exactly the linted files, labelled, and deletes policies an earlier deploy applied that are gone from `rules-dir`; the Falco namespace is labelled `pod-security.kubernetes.io/enforce=privileged` | `sensor`, `rules-dir`, `namespace`, `falco-chart-version`/`-sha256`, `tetragon-chart-version`/`-sha256`, `sidekick-webhook` (http(s), no credentials in the URL), `extra-values`, `timeout` |
| garak LLM Scan | [`garak`](.github/actions/garak/action.yml) | Runs NVIDIA garak probes against an LLM endpoint after a production-host guard; garak and CPU-only PyTorch from a hash-locked requirements file; JSONL/HTML reports; outputs the worst hit rate and whether any probe exceeds the threshold (does not fail on hits; fails on a partial scan, and refuses literal non-loopback IP targets) | `target-config` (required), `target-type` (default: `rest`), `target-name`, `probes`, `generations`, `max-hit-rate` (default: `0.1`), `production-pattern` |
| Runtime Scanners | [`runtime-scanners`](.github/actions/runtime-scanners/action.yml) | Installs or upgrades Trivy Operator (chart 0.36.0) and the Kubescape operator (chart 1.40.4, relevancy and node agent on, other scanners off) into the current kubectl context; namespace labelled with the #114 tags | `cluster-name` (required), `namespace` (default: `security-scanners`), `exclude-namespaces` (default: `actions-runner-system`), `namespace-labels`, chart `-version`/`-sha256` pairs, `trivy-operator-values`, `kubescape-values` |
| Runtime Relevance | [`runtime-relevance`](.github/actions/runtime-relevance/action.yml) | Marks SARIF findings `runtime-relevant` true, false or `unknown` from the export (tag `runtime:not-loaded`) and exposes the export for the EPSS/KEV override's `runtime-relevance-file` | `findings-file`, `image-digest` (without it a finding is never marked not loaded), `max-age-days` (default `3`; an older export marks every finding unknown), `export-file`, `repository` (default: this repository), `token`. Outputs: `findings-file`, `export-file`, `not-loaded` |
| KEV Trigger | [`kev-trigger`](.github/actions/kev-trigger/action.yml) | Matches KEV entries and CISA advisories added in a window against the caller's product list (exposure and owners from the asset register when given) and writes `matches.json` with one validation-trigger issue per match (#187). Run it only from a private repo. See [Threat Feeds](#threat-feeds-mirror-and-composite) | `feeds-dir`, `products`, `register`, `sboms-dir`, `window-days`, `output` |

### GitHub Actionlint

```yaml
jobs:
  lint:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/github-actionlint@<SHA>
```

### Zizmor

```yaml
jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/zizmor@<SHA>
```

### Egress Filter

```yaml
jobs:
  build:
    runs-on: blacksmith-2vcpu-ubuntu-2404
    permissions:
      contents: read
    steps:
      - uses: sparkgeo/github-actions/.github/actions/egress-filter@<SHA>
        with:
          egress-policy: block
          allowed-endpoints: >
            github.com:443
            pypi.org:443
            files.pythonhosted.org:443
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
```

Start in `audit` mode: the job summary lists the destinations block mode would refuse (up to 100; the rest are in the `log-file` output), which is the allowlist to copy. Always allowed: the Actions service hosts the runner itself uses, the Blacksmith host services (`192.168.127.0/24`, `10.123.45.67`), Docker's networks (`172.17.0.0/16` to `172.31.0.0/16`, except a range holding the runner's own address) and the runner's own addresses. Inside this repository the action is used as `./.github/actions/egress-filter`, so it runs after checkout.

Limits:

- A step with `sudo` can stop the agent, which turns the filter off for the rest of the job. The post step then fails a block-mode job, and warns in audit mode.
- Filtering is by IP: other sites on an allowed name's IP (a shared CDN, an Azure storage stamp) are reachable too.
- The Actions artifact, cache and results hosts are always allowed, so a step can upload data through them.
- DNS queries to the system resolvers are allowed, so data encoded in DNS names is not blocked.
- A listed host is allowed on every port.

### OpenSSF Scorecard

SARIF is always uploaded to the GitHub Security tab. Does not require `id-token: write` — `publish_results` defaults to `false` and no OIDC token is consumed.

> **Note on `publish_results`:** Setting `publish_results: true` always fails with HTTP 400. The scorecard webapp verifies that the calling workflow directly invokes `ossf/scorecard-action` as a job step — composite action wrapping hides that call. Keep the default (`false`). To publish to the public OpenSSF database, call `ossf/scorecard-action` directly in your workflow.

```yaml
jobs:
  scorecard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/scorecard@<SHA>
        # publish_results defaults to false — do not set to true (always fails with HTTP 400)
```

### Dependency Review

Works on `pull_request` events (automatic base/head from PR context) and on push/non-PR events by passing `base-ref`/`head-ref` explicitly. Skip on initial branch push (`event.before` = zero SHA — no base to compare).

```yaml
jobs:
  dependency-review:
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request' || (github.event_name == 'push' && github.ref == 'refs/heads/main' && github.event.before != '0000000000000000000000000000000000000000')
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/dependency-review@<SHA>
        with:
          fail-on-severity: high                              # critical | high | medium | low | none
          allow-licenses: MIT, Apache-2.0, BSD-2-Clause      # SPDX identifiers; deps with other licenses fail
          comment-summary-in-pr: always                       # always | on-failure | never
          # allow-ghsas: GHSA-xxxx-xxxx-xxxx                  # only for a dependency vulnerable on purpose (a test fixture); say why here
          base-ref: ${{ github.event_name == 'push' && github.event.before || '' }}  # leave empty on pull_request
          head-ref: ${{ github.event_name == 'push' && github.sha || '' }}           # leave empty on pull_request
```

### License Scan (licence policy gate)

SecOps plan Step 7 Baseline (issue #69): one written policy, [`docs/license-policy.md`](docs/license-policy.md) (allowed, allowed with notice, denied, and why), applied everywhere by `license-scan.yml`, which runs the dependency-review composite; the composite holds the policy's allowlist, so no repository copies the list. CI-only tools with copyleft licences are exempted by purl; anything else outside the classes needs a security exception. Repositories without the dependency graph apply the same list locally with the hooks in [`examples/license.pre-commit-config.yaml`](examples/license.pre-commit-config.yaml).

```yaml
jobs:
  license-scan:
    if: github.event_name == 'pull_request' || (github.event_name == 'push' && github.ref == 'refs/heads/main' && github.event.before != '0000000000000000000000000000000000000000')
    permissions:
      contents: read
      pull-requests: write   # only for the summary comment
    uses: sparkgeo/github-actions/.github/workflows/license-scan.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      # runs-on: ubuntu-latest   # without the Blacksmith GitHub App
```

### Verification (program verification ladder)

SecOps plan Step 39 (issue #132, parent #124): contracts and property tests, symbolic execution, fuzzing, deductive verification, model checking and machine-checked proof, each a rung that runs on every PR. The repository's `verify.yml` ([schema](policies/verification/verify.schema.json), [example](docs/examples/verify.yml)) says which rung covers which path; `verify-map.yml` validates it and resolves the changed files, the planned language workflows (`verify-python.yml` #125, `verify-go.yml` #126, `verify-ts.yml` #127) and cross-language ones (#128 to #131) will read the same map and report in the vocabulary of the plan's reference `verify-brief.yml`. The ladder, how to read each verdict, where verification pays off in geospatial code, opaque boundaries, the `summary.json` contract ([schema](policies/verification/summary.schema.json)), evidence retention per tier and the PR template section: [`docs/verification.md`](docs/verification.md).

```yaml
jobs:
  verify-map:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/verify-map.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      # require-table: true   # Standard tier
  verify-python:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
      security-events: write   # CrossHair SARIF annotations
    uses: sparkgeo/github-actions/.github/workflows/verify-python.yml@<SHA>
    with:
      actions-ref: <SHA>
      # working-directory: backend
      # tier: standard            # mutmut; uncontracted or "Not confirmed" high-risk functions block
      # strict-high-risk: true    # once the existing modules are contracted
  verify-go:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-go.yml@<SHA>
    with:
      actions-ref: <SHA>
      # working-directory: services/tiler
      # tier: standard            # gremlins; staticcheck/nilaway/errcheck, properties and corpus hygiene block
      # runs-on: ubuntu-latest   # default is Blacksmith x64; without the Blacksmith app the job waits until cancelled
  verify-ts:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-ts.yml@<SHA>
    with:
      actions-ref: <SHA>
      # working-directory: frontend
      # tier: standard            # XState paths, Stryker, blocking on tsc errors and unvalidated entry points
  verify-dafny:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-dafny.yml@<SHA>
    with:
      actions-ref: <SHA>
      output-dirs: py=src/verified_core,go=internal/verifiedcore,js=web/src/verified-core
      output-name: verified   # py/go directory suffix and the js file name (verified.js)
      # runs-on: ubuntu-latest   # default is Blacksmith x64; without the Blacksmith app the job waits until cancelled

  verify-gobra:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-gobra.yml@<SHA>
    with:
      actions-ref: <SHA>
      # packages: internal/geom   # default: changed files whose verify.yml entry has the gobra rung
      # runs-on: ubuntu-latest   # default is Blacksmith x64; without the Blacksmith app the job waits until cancelled

  verify-models:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-models.yml@<SHA>
    with:
      actions-ref: <SHA>
      # specs-dir: specs/
      # use-apalache: true        # symbolic check; specs need @type annotations
      # runs-on: ubuntu-latest   # default is Blacksmith x64; without the Blacksmith app the job waits until cancelled

  verify-lean:
    permissions:
      contents: read
      pull-requests: write     # the rolling brief comment
    uses: sparkgeo/github-actions/.github/workflows/verify-lean.yml@<SHA>
    with:
      actions-ref: <SHA>
      # project-dir: proofs/
```

A contracted module with a Hypothesis property and a CrossHair-confirmed postcondition: [`docs/examples/verify/python/`](docs/examples/verify/python/).

A Go package with a `Fuzz*` round-trip target and a `rapid` property: [`docs/examples/verify/go/`](docs/examples/verify/go/).

A TypeScript module with a branded `Degrees` type, a zod boundary schema, fast-check properties and an XState machine: [`docs/examples/verify/ts/`](docs/examples/verify/ts/). The workflow uses the project's own `typescript`, `eslint` + `typescript-eslint`, `vitest`, `xstate` + `@xstate/graph` and `@stryker-mutator/core`; a missing one is skipped with a warning.

A Dafny quadkey core proven once (`Decode(Encode(x, y, zoom)) == (x, y, zoom)`) and compiled to Python, Go and JavaScript, each with a consumer test: [`docs/examples/verify/dafny/`](docs/examples/verify/dafny/).

An orientation predicate with Gobra pre- and postconditions: [`docs/examples/verify/go-gobra/`](docs/examples/verify/go-gobra/).

A retry-with-idempotency-key protocol in TLA+ and a tenant-isolation model in Alloy: [`docs/examples/verify/models/`](docs/examples/verify/models/).

A Mathlib proof that every longitude lands in an existing XYZ tile column: [`docs/examples/verify/lean/`](docs/examples/verify/lean/).

### Accessibility Scan (WCAG 2.1 AA, axe-core)

SecOps plan Step 7 Standard (issue #70): client contracts ask for WCAG 2.1 AA (AODA, ADA), and axe-core encodes those rules under the tags `wcag2a`, `wcag2aa` and `wcag21aa`, so the gate is scoped to exactly that set. It scans a deployed preview URL, or serves the static build in the job and scans every path in `urls-file` (one per line, `/` when absent; `#` starts a comment only at line start or after whitespace, so `/#/route` is kept). Each URL must answer 2xx first: a 404 would otherwise be audited as a clean page. For a single-page app served from `build-dir`, set `spa-fallback: true` so client-side routes such as `/login` get `index.html`. The JSON results and an HTML report are uploaded as `a11y-report`; the job summary lists violations per page and per rule with the fix page; every violation is a PR annotation.

```yaml
jobs:
  a11y:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/a11y-scan.yml@<SHA>
    with:
      actions-ref: <SHA>                      # same SHA as above
      build-command: npm ci && npm run build  # produces build-dir in the job
      build-dir: dist
      spa-fallback: true                      # client-side routes get index.html
      urls-file: .a11y-urls.txt               # /, /login, /dashboard, ...
      # target-url: https://preview.example.com   # scan a deployment instead
      # load-delay: '2000'                    # client-rendered app: wait before auditing
```

**Report-only mode (Baseline tier)**: set `fail-on-violations: false`. The scan still runs on every PR, writes the reports and the summary, and annotates violations as warnings; violations never fail the job, and the summary notes the mode. The job still fails when a URL does not answer 2xx, the build directory is missing, or axe returns no result for a page: those are broken scans, not clean ones. Adopt it first, fix the backlog from the HTML report, then switch to `true` (the default) for the Standard-tier gate. Widen or narrow the rule set with `tags` (for example add `best-practice`, or drop `wcag21aa` for a legacy target).

### Fuzz (scheduled, input-handling code)

SecOps plan Step 39 Advanced (issue #76): services parse untrusted input (GeoJSON, STAC items, COG headers, tile requests), and fuzzing finds the crashes and hangs in that code that unit tests do not. Fuzzing never finishes, so it is time-boxed and scheduled, not a PR gate; the short per-PR replay of changed packages is #126, and both share the `Fuzz*` naming and the `testdata/fuzz` corpus so a crasher found here replays on every PR. Targets: atheris scripts (`python`), `<package>:<FuzzFunc>` (`go`), cargo-fuzz target names (`rust`). Crash inputs and the corpus are uploaded as `fuzz-crashes-<name>` and `fuzz-corpus-<name>` (`<name>` defaults to the runtime) for `retention-days`, the corpus is cached between runs, and a crash opens one `fuzz-crash` issue per target. Later runs comment on that issue only when they find a crash input with a new sha256. The Go corpus cache uses the `fuzz-go-` key prefix and path list of `verify-go.yml`, so its per-PR fuzz restores what this run grows.

**Private repositories only by default.** A public repository's run logs, job summaries, artefacts and issues are readable by anyone, and a crash log often carries the reproducer (libFuzzer prints small inputs in Base64). The fuzz job therefore fails in a public repository unless `allow-public-repo: true`. Fuzz a public project from a private mirror, and report what it finds through a private security advisory, not a public issue.

```yaml
on:
  schedule:
    - cron: '0 3 * * *'
  workflow_dispatch:

jobs:
  fuzz-python:
    permissions:
      contents: read
      issues: write          # the tracking issue; drop with open-issue: false
    uses: sparkgeo/github-actions/.github/workflows/fuzz.yml@<SHA>
    with:
      actions-ref: <SHA>     # same SHA as above
      runtime: python
      targets: fuzz/fuzz_geojson.py,fuzz/fuzz_stac.py
      setup-command: pip install -e .
      duration: 10m
  fuzz-go:
    permissions:
      contents: read
      issues: write
    uses: sparkgeo/github-actions/.github/workflows/fuzz.yml@<SHA>
    with:
      actions-ref: <SHA>
      runtime: go
      targets: ./internal/tiles:FuzzParseTileRequest,./internal/cog:FuzzHeader
```

Set `fail-on-crash: false` to keep the scheduled job green on a crash and rely on the issue and the artefacts instead. A target that did not run (missing script, build error, a Go fuzz function that no longer exists) still fails the job and is counted in `error-count`, so fuzzing cannot stop silently. The run refuses to start when the targets times `duration` plus setup do not fit in `timeout-minutes`; raise it or split the targets over several calls with distinct `name` values. The issue is filed by a separate `report` job: the fuzz job, which runs `setup-command` and the targets, holds only `contents: read`.

atheris is installed from the hash lock in `.github/actions/fuzz/requirements.txt` into the setup-python interpreter, next to the project, so `python-version` must be 3.12, 3.13 or 3.14 on an x86_64 runner. Rust targets need `cargo fuzz init` in the repository; the workflow installs the floating nightly toolchain and cargo-fuzz at `cargo-fuzz-version` (cached), and this repository's CI checks the driver against a stub cargo only.

### Renovate (dependency updates, release cooldown)

SecOps plan Steps 3 and 7 (issue #86): Dependabot owns the `github-actions` ecosystem (#87) and Renovate owns everything else from one central runner in a private repository ([`docs/examples/renovate/`](docs/examples/renovate/): its logs name every repository it updates, private ones included, so it does not run from this public repository), so every repository gets the same policy from one `renovate.json` line: `{"extends": ["github>sparkgeo/github-actions"]}`. The shared preset waits five days before pulling a new release (the compromised-package window), lets security fixes through at once, pins Docker digests, groups minor and patch updates, and leaves lock-file maintenance off (it has no cooldown) unless a repository turns it on next to its package manager's own cooldown. The same cooldown at install time for pnpm, npm and uv, the manager split and the one-time App setup: [`docs/dependency-management.md`](docs/dependency-management.md).

### PII Scan (presidio)

SecOps plan Step 23 Standard (issue #97): secrets detection catches credentials, this gate catches the data those credentials protect. presidio analyses the text and data files a PR changes (`**/*.md`, `*.txt`, `*.rst`, `*.csv`, `*.json`, `*.yaml`, `*.ipynb`, `*.sql`, `**/fixtures/**` by default) with its predefined recognizers plus [`policies/pii/recognizers.yml`](policies/pii/recognizers.yml) (Canadian SIN with a Luhn check, Canadian postal code next to a name, a client-identifier placeholder). Structured entities (`CREDIT_CARD`, `US_SSN`, `CA_SIN`, `IBAN_CODE`) block; `EMAIL_ADDRESS`, `PHONE_NUMBER`, `IP_ADDRESS`, `PERSON`, `LOCATION` advise, since product names, changelog authors and place names in a geospatial repository fire them. The repository's data tier ([`docs/data-classification.md`](docs/data-classification.md) section 4) says which list and threshold to pass. Placeholders go in `.pii-allowlist.yml` (literals, regexes, paths, each with a reason; a change needs a second reviewer). Findings carry entity, file, line and column only: a matched value is never printed, logged or written to the SARIF.

```yaml
# .github/workflows/pii.yml
name: PII Scan
on: [pull_request]
jobs:
  pii:
    permissions:
      contents: read
      security-events: write   # SARIF; drop with sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/pii-scan.yml@<SHA>
    with:
      actions-ref: <SHA>       # same SHA as above
      # Confidential tier (docs/data-classification.md section 4):
      # block-entities: CREDIT_CARD,US_SSN,CA_SIN,IBAN_CODE,PHONE_NUMBER,EMAIL_ADDRESS
      # score-threshold applies to every entity: keep 0.7 while PHONE_NUMBER
      # blocks (it scores about 0.4 without a context word such as "phone").
      # model: en_core_web_lg   # better NER, ~400 MB download, cached by version
```

Egress for the install step: `pypi.org` and `files.pythonhosted.org` (the hash-locked `requirements.txt`), and `github.com` plus its release-asset hosts (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`) for the SHA-256-checked model wheel. The virtualenv is cached on the lock hash, model, Python version, runner image and arch. `.pii-allowlist.yml` silences findings, so put it under CODEOWNERS (`/.pii-allowlist.yml @<security-team>`) with a ruleset that requires code-owner review; the scan also warns when a PR changes it.

### Anonymise Fixtures (postgresql_anonymizer)

SecOps plan Step 36 Standard (issue #123): no production personal data in lower environments needs a supply of realistic test data. The workflow masks a production dump in place with postgresql_anonymizer (declarative `SECURITY LABEL` rules; a geohash truncation for geometry so location trails cannot be re-identified), then presidio scans the dump as the independent check and only a clean dump is published. It runs in a protected environment because the input is production data. Rule authoring, geohash precision guidance, when ARX is the better tool and the documented re-identification spot check: [`docs/anonymisation.md`](docs/anonymisation.md); starter rules: [`docs/examples/anon-rules.sql`](docs/examples/anon-rules.sql).

```yaml
jobs:
  anonymise:
    needs: dump            # uploaded prod-dump with retention-days: 1
    permissions:
      contents: read
      actions: write       # read the environment's rules, delete the source artefact
    uses: sparkgeo/github-actions/.github/workflows/anonymise-fixtures.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above; must be a commit SHA
      source-dump-artifact: prod-dump
      environment: anonymise   # create it with required reviewers first
```

### PII Data Flow (privado)

SecOps plan Step 23 Standard (issue #99): the document and fixture scanners find personal data at rest in a repository; privado reads the application source to find where it enters (request parameters, forms), where it is stored (databases, logs) and where it leaves (third-party APIs and SDKs). That map is what Step 23 Standard and the RoPA in Step 36 need. The workflow runs the privado-core image offline on the runner (the code never leaves it, nothing is uploaded to privado.ai), diffs the result against the `privado-baseline` artefact from the last push to the default branch, posts one updating PR comment listing the new data elements, sinks and third-party destinations, uploads the full report as `privado-report`, and with `fail-on-new-sinks: true` fails the PR on a third-party sink, destination or data-element flow that is not in the baseline. With no usable baseline (first run, or the 90-day artefact expired in a quiet repo) the PR is reported in full with a warning, and with `fail-on-new-sinks` the gate fails unless `allow-missing-baseline: true` is set for a one-off bootstrap. Languages: Java, JavaScript, Go, C#, Python, PHP, Kotlin, Ruby (privado-core).

```yaml
# .github/workflows/pii-dataflow.yml
name: PII Data Flow
on:
  pull_request:
  push:
    branches: [main]   # refreshes the baseline
jobs:
  dataflow:
    permissions:
      contents: read
      actions: read          # download the baseline artefact
      pull-requests: write   # the comment
    uses: sparkgeo/github-actions/.github/workflows/pii-dataflow.yml@<SHA>
    with:
      actions-ref: <SHA>     # same SHA as above
      # fail-on-new-sinks: true
      # working-directory: services/api
```

The image is about 2.8 GB and is pulled from `public.ecr.aws` on every run (not cached by GitHub); budget two to four minutes. The composite's `extra-args` passes further privado-core flags such as `--force-language python` or `--monolith`.

### RoPA Check (record of processing activities)

SecOps plan Step 36 (issue #119): the record of processing activities lives in `ropa.yml` at the repository root, one entry per activity with purpose, lawful basis, data subjects and categories, classification, stores, processors, retention and owner ([`docs/ropa.md`](docs/ropa.md) maps every field to GDPR Art. 30 and the plan's RoPA columns). CI validates it against [`policies/privacy/ropa.schema.json`](policies/privacy/ropa.schema.json) and checks completeness, not judgement: every confidential or restricted store in the asset inventory (#115) must have an activity, every third-party sink in the privado data-flow report (#99) must have a processor row, and purposes must not be placeholders. Start from [`docs/examples/ropa.yml`](docs/examples/ropa.yml); run with `fail-on: none` while the record is being written (Baseline), then `missing` (Standard).

```yaml
jobs:
  ropa:
    permissions:
      contents: read
      actions: read
      pull-requests: write
    uses: sparkgeo/github-actions/.github/workflows/ropa-check.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
```


### DSAR Test (export and erasure scripts)

SecOps plan Step 36 Standard (issue #122): the repository keeps `scripts/dsar/export.sh` and `scripts/dsar/erase.sh` and lists in `ropa.yml` where each subject is referenced (`subject_keys`); the harness runs them monthly in a fresh PostGIS container against a synthetic subject and a bystander, asserts that the export covers every identifier and nothing of the bystander, that erasure clears every `subject_keys` table (or anonymises the ones that must stay, keeping their rows), leaves the bystander's rows and every foreign key intact, and keeps the bundle and the assertion log for 400 days as the annual evidence. The contract, a worked example for a small PostGIS schema, the monthly schedule and the 30-day checklist of what stays manual: [`docs/dsar.md`](docs/dsar.md).

```yaml
on:
  schedule:
    - cron: '0 6 1 * *'
jobs:
  dsar:
    permissions:
      contents: read
      issues: write
    uses: sparkgeo/github-actions/.github/workflows/dsar-test.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      migrate-command: psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/schema.sql
      seed-command: scripts/dsar/seed.sh
```

### Retention Check (retention and residency in IaC)

SecOps plan Step 36 Standard (issue #120): `retention.yml` at the repository root declares, per data store, how long data is kept, by which mechanism, and where it may live; CI compares it with the OpenTofu plan JSON or the CDK synth template and lists every store as declared, implemented and status. S3 lifecycle rules, CloudWatch retention, RDS backup retention and DynamoDB TTL must match the table, AWS Backup expiry (and each copy's) is capped at the longest retention plus a grace, sensitive resources and their replication and backup-copy destinations must sit in the allowed regions, and every confidential or restricted store needs an entry. Mechanisms, the backup-expiry position and the GCP and Azure equivalents: [`docs/retention.md`](docs/retention.md); starter: [`docs/examples/retention.yml`](docs/examples/retention.yml).

```yaml
jobs:
  retention:
    permissions:
      contents: read
      pull-requests: write
    uses: sparkgeo/github-actions/.github/workflows/retention-check.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      plan-artifact: plan-infra   # uploaded by your plan job, which has the cloud credentials
      plan-json: plan.json
```

Never commit plan JSON: it holds sensitive values in plaintext. The plan job, CDK and the other inputs: [`docs/retention.md`](docs/retention.md#consuming).

### Privacy Review Gate

SecOps plan Step 36 Standard (issue #121): a change that touches personal or location data merges only after a privacy review. The gate triggers on privacy paths (`ropa.yml`, `retention.yml`, migrations, models, schemas, and `.tf`/`.tofu`/`.json`/`.ts`/`.py`/`.yaml`/`.yml` files naming a `ropa.yml` store), on a new data flow in the privado report (#99) or on a filled-in PIA section in the PR body, and then requires the `privacy-review` label, an approving review on the current head from the privacy owner team and a link to a PIA written from [`docs/pia-template.md`](docs/pia-template.md). Setup, the PR template section, the CODEOWNERS snippet and the ruleset guidance: [`docs/privacy-review.md`](docs/privacy-review.md).

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled, edited]
  pull_request_review:
    types: [submitted, dismissed]
jobs:
  gate:
    permissions:
      contents: read
      pull-requests: write
      actions: read
    uses: sparkgeo/github-actions/.github/workflows/privacy-review-gate.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
```

**Proxy registry (Advanced, #231).** When the org sets `REGISTRY_NPM_URL`, `REGISTRY_PYPI_URL`, `REGISTRY_GO_URL` or `REGISTRY_DOCKER_MIRROR`, `lint-precommit.yml` calls the `registry-config` composite before installing anything (other reusable workflows add it as they gain install steps), so packages come through the org proxy instead of the public registries. Unset, nothing changes. Which proxy for which ecosystem, quarantine and cooldown at the proxy: [proxy registry](docs/dependency-management.md#proxy-registry).

### Storage Optimizer

Reclaims ~30 GB on `ubuntu-latest` runners — useful before large build or scan jobs.

```yaml
steps:
  - uses: sparkgeo/github-actions/.github/actions/storage-optimizer@<SHA>
```

### Terramate + OpenTofu Setup

```yaml
steps:
  - uses: sparkgeo/github-actions/.github/actions/terramate-opentofu-setup@<SHA>
    with:
      opentofu_version: "1.10.0"   # optional — matches the action default
      terramate_version: "0.14.7"  # optional — matches the action default
```

The action will fail the job if `terramate generate` produces uncommitted output, ensuring generated files are always in sync with the source of truth.

### AWS OIDC Auth

Exchanges a GitHub OIDC token for short-lived AWS credentials — no static key stored as a secret. See [docs/oidc-trust-policies.md](docs/oidc-trust-policies.md) for IAM trust policy setup and migration checklist.

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write    # required for OIDC token exchange
      contents: read
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/aws-oidc-auth@<SHA>
        with:
          role-arn: ${{ vars.AWS_DEPLOY_ROLE_ARN }}
          aws-region: ca-central-1
      # AWS credentials now available in environment
      - run: aws sts get-caller-identity
```

Store the role ARN as a repository or environment **variable** (not a secret — ARNs are not sensitive). For production deployments, add a `environment: production` key to the job and configure required reviewers in Settings → Environments.

### GCP OIDC Auth

Exchanges a GitHub OIDC token for short-lived GCP credentials by impersonating a service account — no JSON key stored as a secret. See [docs/oidc-trust-policies.md](docs/oidc-trust-policies.md#gcp) for the Workload Identity pool, provider and binding, and for the key inventory.

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write    # required for OIDC token exchange
      contents: read
    steps:
      - uses: actions/checkout@<SHA>    # before the auth step: checkout cleans the workspace
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/gcp-oidc-auth@<SHA>
        with:
          workload-identity-provider: ${{ vars.GCP_WIF_PROVIDER }}
          service-account: ${{ vars.GCP_DEPLOY_SERVICE_ACCOUNT }}
      - run: gcloud auth list
```

Store both values as repository or environment **variables**. The action writes a `gha-creds-*.json` file into the workspace for the rest of the job: keep it out of artifacts and Docker build contexts. It is not run in this repository's CI, because there is no sandbox GCP project to federate with.

### Gitleaks Secret Scan

Two layers of secret detection — a local pre-commit hook (instant, zero CI cost) and a CI gate (catches contributors without the hook).

**Local hook** — add to the consuming repo's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: 83d9cd684c87d95d656c1458ef04895a7f1cbd8e  # v8.30.1 — pin to the SHA, not the tag
    hooks:
      - id: gitleaks
```

**CI gate** — call the reusable workflow on every PR:

```yaml
# .github/workflows/secrets.yml
name: Secrets Detection
on: [pull_request]
permissions:
  contents: read
jobs:
  gitleaks:
    uses: sparkgeo/github-actions/.github/workflows/secrets-precommit.yml@<SHA>
    with:
      actions-ref: <SHA>   # pin to the SAME SHA so the composite is immutable too
```

Or drop the composite action straight into an existing job:

```yaml
- uses: actions/checkout@<SHA>
  with:
    persist-credentials: false
    fetch-depth: 0          # full history so the PR commit range can be scanned
- uses: sparkgeo/github-actions/.github/actions/gitleaks@<SHA>
```

**Allowlisting false positives** — add a `.gitleaks.toml` to the consuming repo root. Every entry must carry a comment explaining why the finding is a false positive:

```toml
[allowlist]
  description = "Allowlisted patterns"
  paths = [
    '''tests/fixtures/''',
    '''docs/examples/''',
  ]
  regexes = [
    '''EXAMPLE_KEY_[A-Z0-9]{20}''',  # synthetic example keys in docs
  ]
```

**Structured PII rules (#98)** — [`policies/pii/gitleaks-pii.toml`](policies/pii/gitleaks-pii.toml) adds `PII-CREDIT_CARD`, `PII-US_SSN`, `PII-CA_SIN`, `PII-IBAN_CODE` and `PII-E164_PHONE` on top of the secret rules, with the published test numbers and reserved fictional ranges allowlisted. Every enabled PII rule fails the scan like a secret (gitleaks has no per-rule advise mode). Where [`docs/data-classification.md`](docs/data-classification.md) section 4 marks a rule `advise` for the repository's tier, turn it off with `disabledRules` in the vendored setup below (for example `disabledRules = ["PII-E164_PHONE"]` under `[extend]`). In CI, set `pii-rules: true` on `secrets-precommit.yml` (or `extra-config` on the composite); the rules are merged on top of the repo's own `.gitleaks.toml`, so its allowlists still apply. If that `.gitleaks.toml` already has an `[extend] path` (the vendored setup), the composite uses it as it is and warns instead of merging, because one more `[extend]` level would push gitleaks past its depth limit and drop the default secret rules. A missing `extra-config` file fails the step, so an `actions-ref` older than this change cannot pass with the PII rules silently off. For the pre-commit hook, vendor the file at the pinned SHA and point the repo config at it so the hook and CI use the same rules:

```bash
curl -sSfL -o .gitleaks-pii.toml https://raw.githubusercontent.com/sparkgeo/github-actions/<SHA>/policies/pii/gitleaks-pii.toml
```

```toml
# .gitleaks.toml
[extend]
path = ".gitleaks-pii.toml"   # the PII file itself extends the default secret rules
# disabledRules = ["PII-E164_PHONE"]   # rules section 4 marks advise for this tier

[[allowlists]]
description = "synthetic fixtures (#123)"
paths = ['''tests/fixtures/''']
```

Findings carry the `PII-` prefix and the `pii` tag in the report, so they are told apart from secrets; values are redacted in logs and reports. True-positive samples are generated at test time and never committed ([`tests/gitleaks-pii/run.sh`](tests/gitleaks-pii/run.sh)).

### TruffleHog Verified Scan

The PR-stage counterpart to gitleaks. Where gitleaks flags *patterns* fast, TruffleHog confirms which matches are **live, verified credentials** before blocking — cutting false-positive noise. Findings upload to the Security tab as SARIF (verified → `error`, unverified → `warning`).

Run both gates together on every PR:

```yaml
# .github/workflows/secrets.yml
name: Secrets Detection
on: [pull_request]
permissions:
  contents: read
jobs:
  gitleaks:
    uses: sparkgeo/github-actions/.github/workflows/secrets-precommit.yml@<SHA>
    with:
      actions-ref: <SHA>

  trufflehog:
    uses: sparkgeo/github-actions/.github/workflows/secrets-scan.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # required for SARIF upload
    with:
      actions-ref: <SHA>
```

**Gate behaviour:** a verified active secret hard-blocks the merge immediately. Unverified pattern matches are surfaced as warnings in the Security tab only (set `only-verified: false` to block on those too).

**When a verified secret is detected:** revoke it immediately (do not wait for the PR to close), rotate at the source, then purge it from git history with `git filter-repo` / BFG and coordinate a force-push. See [SECURITY.md](SECURITY.md).

### Lint Pre-commit

The non-bypassable CI counterpart to a developer's local pre-commit hook — runs the consuming repo's `.pre-commit-config.yaml` against the PR diff so anything that slipped past a missing local hook is still caught. Language-agnostic; all tool config lives in the consuming repo. Shared across the app, IaC, and Helm lint stages (#9 / #10 / #11).

```yaml
# .github/workflows/lint.yml
name: Lint
on: [pull_request]
permissions:
  contents: read
jobs:
  pre-commit:
    uses: sparkgeo/github-actions/.github/workflows/lint-precommit.yml@<SHA>
    with:
      actions-ref: <SHA>   # pin to the SAME SHA so the composite is immutable too
```

The consuming repo provides a `.pre-commit-config.yaml` at its root — e.g. for a Python + Node.js repo:

```yaml
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: <SHA>  # v0.x.x
    hooks:
      - id: ruff
      - id: ruff-format
  - repo: https://github.com/rbubley/mirrors-prettier
    rev: <SHA>  # v3.x.x
    hooks:
      - id: prettier
```

### Lint App (MegaLinter)

The PR-stage gate for application source. [MegaLinter](https://github.com/oxsecurity/megalinter) auto-detects every language in the repo and runs the right linter/formatter check for each — no per-language config in the workflow call. Findings upload to the Security tab as SARIF; the job blocks on any linter error.

```yaml
# .github/workflows/lint.yml
name: Lint
on: [pull_request]
jobs:
  pre-commit:
    uses: sparkgeo/github-actions/.github/workflows/lint-precommit.yml@<SHA>
    with:
      actions-ref: <SHA>

  app:
    uses: sparkgeo/github-actions/.github/workflows/lint-app.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # required for SARIF upload
    with:
      flavor: python                              # smallest image that covers your stack (see below)
      filter-regex-exclude: 'dist/|generated/'   # optional; empty defers to FILTER_REGEX_EXCLUDE in your .mega-linter.yml
```

Tune linters via an optional `.mega-linter.yml` in the consuming repo (enable/disable specific linters, set `DISABLE_ERRORS` per tool, etc.).

**Pick a flavor.** Image pull dominates run time: the full image is ~4.8 GB compressed (about 3 minutes); flavors are 1.5–2.7 GB. MegaLinter runs via `docker run` so exactly one image is pulled. Supported values of `flavor`: `full` (default), `cupcake`, `documentation`, `ci_light`, `python`, `javascript`, `terraform`, `go`. Linter coverage per flavor: <https://megalinter.io/latest/flavors/>. This repo's own CI uses `documentation` (ACTION, BASH, JSON, MARKDOWN, YAML).

**Diff-only on PRs.** `validate-all-codebase` defaults to `auto`: pull requests lint only files changed against `default-branch`; pushes and manual runs lint everything. Set `true` or `false` to override.

> **Org allowlist:** `lint-app.yml` uses `oxsecurity/megalinter`, so `oxsecurity/*` must be on the org allowlist (already added in [approved-actions](docs/approved-actions.md); apply with the `gh api` allowlist update if not yet live).

### Lint IaC (tflint)

The PR-stage gate for Terraform / OpenTofu. Runs `tflint --recursive`; cloud-provider rule sets are activated by a `.tflint.hcl` in the consuming repo, so the workflow is provider-agnostic. Findings show as inline PR annotations and the job blocks on any finding at or above `fail-on-severity` (`high` = tflint errors, `medium` = warnings too; see [gate policy](docs/gate-policy.md)). Plugin downloads are cached.

```yaml
# .github/workflows/lint.yml (add to the same file)
  iac:
    uses: sparkgeo/github-actions/.github/workflows/lint-iac.yml@<SHA>
    with:
      actions-ref: <SHA>
      directory: .                      # default; point at a subdir if IaC lives there
      fail-on-severity: high            # default; 'medium' to block on warnings too
```

Add a `.tflint.hcl` to the consuming repo root to enable provider rule sets — e.g. AWS:

```hcl
plugin "aws" {
  enabled = true
  version = "0.x.x"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}
```

Swap `aws` for `google` ([tflint-ruleset-google](https://github.com/terraform-linters/tflint-ruleset-google)) or `azurerm` ([tflint-ruleset-azurerm](https://github.com/terraform-linters/tflint-ruleset-azurerm)). The default `terraform` ruleset is always active with no `.tflint.hcl`.

For the local fast-feedback stage, copy [`examples/iac.pre-commit-config.yaml`](examples/iac.pre-commit-config.yaml) to your repo root as `.pre-commit-config.yaml` (`terraform_fmt` / `terraform_validate` / `terraform_tflint`) and gate it in CI with `lint-precommit.yml`.

#### OpenTofu & Terramate notes

- **OpenTofu:** works on Terraform-compatible `.tf` files. tflint does **not** read `.tofu` files and does not understand OpenTofu-only syntax (e.g. the state/plan `encryption` block, 1.7+). Standard `.tf` OpenTofu code lints fine; keep OpenTofu-specific config out of `.tf` if you hit false positives.
- **Terramate:** tflint ignores `.tm.hcl` stack files (only `.tf` is linted). If you **commit** terramate-generated `.tf` (`_terramate_generated_*.tf`), `tflint --recursive` lints those too — they often trip rules like `terraform_required_providers` or `terraform_unused_declarations` that you can't hand-fix. Either fix the generate templates, disable those rules in `.tflint.hcl`, or rely on the default `high` floor (these are tflint `Warning`-level, so they annotate but do not block).

### IaC Scan (checkov)

The PR-stage security gate for Terraform / OpenTofu (and CloudFormation, Kubernetes, Helm via `frameworks`). [checkov](https://github.com/bridgecrewio/checkov) ships AWS, GCP, and Azure policies, so one workflow serves every cloud. Complements `lint-iac.yml`: tflint checks style and provider-specific correctness; checkov checks security posture (public buckets, open security groups, missing encryption, …).

```yaml
# .github/workflows/iac-scan.yml  (in each consuming repo)
name: IaC Scan
on: [pull_request]
jobs:
  checkov:
    uses: sparkgeo/github-actions/.github/workflows/iac-scan.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # required for SARIF upload
    with:
      actions-ref: <SHA>
      directory: infra            # default '.'
      fail-on-severity: high      # default; 'none' to report without blocking
      # runs-on: ubuntu-latest    # default is Blacksmith x64; use this without the Blacksmith app
```

checkov publishes Linux x86_64 binaries only, so the job must run on a Linux x64 runner; the composite fails with a clear error on anything else.

**What fails the job besides findings.** A `directory` that does not exist; a `.checkov.yaml` / `.checkov.yml` in `directory` or the repo root (it could switch checks off, so the composite refuses it); checkov writing no report. Files checkov cannot parse are not scanned, so they block like a finding (at every threshold, `none` included). A directory with no files of the selected `frameworks` passes with a warning. `helm` and `kustomize` need a tool on `PATH` (helm v3 or later; kustomize or kubectl), and checkov skips the framework silently without it: the composite fails when the framework (or `all`) is requested, the directory holds a `Chart.yaml` or `kustomization.yaml`/`.yml` outside hidden directories, and the tool is missing. Callers of `iac-scan.yml` choose a runner that has it with `runs-on`, or drop the framework.

**Severity.** The community checkov CLI attaches no severity to findings (that needs a Prisma Cloud API key), so every failed check counts as `high`: `high`, `medium`, and `low` block on any finding, `critical` and `none` never block (see [gate policy](docs/gate-policy.md)). The composite runs checkov offline (`--skip-download`), so it ignores `BC_API_KEY` / `PRISMA_API_URL` with a warning: a key switches checkov to Prisma Cloud mode, which reports no severities offline and can skip the scan. Results are never uploaded (`--skip-results-upload`). Use `none` for an advisory rollout on a repo with existing findings, then switch to `high`.

**Suppressing a finding.** Put the skip comment inside the resource block, with a reason; it is reviewed like code:

```hcl
resource "aws_s3_bucket" "site" {
  # checkov:skip=CKV_AWS_18:Static site bucket; access logs are collected at the CDN
  bucket = "example-site"
}
```

`skip-checks` disables a check ID for the whole run; prefer the inline form. On a private repo without a Code Security licence, set `sarif-upload: false` (annotations and the log still work).

**Managed AI services** (`ai-services`, default `true`; SecOps plan Step 17 Standard, issue #189). Behaviour change: callers that do not set the input get three more blocking controls when they move `actions-ref` (or at once, if `actions-ref` tracks `main`); set `ai-services: false` to turn the group off, or skip single ids as below. The curated built-in checks for Bedrock, SageMaker, Vertex AI and Azure OpenAI (no public model endpoints, CMK encryption, guardrails, notebook and identity hygiene) are listed in [`policies/ai/checks.txt`](policies/ai/checks.txt); the main scan already runs them, and `tests/iac-scan/ai-services.sh` checks that every id exists in the pinned checkov. A second pass adds three logging controls the built-ins lack: `SPK_AI_1`, Bedrock model invocation logging declared wherever Bedrock resources are (a script, [`ai-logging.py`](.github/actions/checkov/ai-logging.py), because a graph policy cannot express "B exists when A exists"); `SPK_AI_2`, Vertex AI endpoint request-response logging with `enabled = true`; `SPK_AI_3`, a diagnostic setting on every Cognitive Services account. `SPK_AI_1` is repo-wide: one `aws_bedrock_model_invocation_logging_configuration` anywhere under `directory` satisfies it, since the setting is per account and region. If another repository owns that setting, add `SPK_AI_1` to `skip-checks`, or put `# checkov:skip=SPK_AI_1: <reason>` inside the Bedrock resource. CloudFormation templates get a notice, since the setting has no template resource; verify it in the account. All three block when `fail-on-severity` is `high`, `medium` or `low` (unscored findings count as `high`, as in the main scan) and report only at `critical` or `none`. The second pass uploads SARIF under its own category, `checkov-ai-<directory>`. The fixtures under `tests/iac-scan/fixtures/ai` hold one compliant and one failing stack per service.

### CSPM Scan (prowler)

A scheduled posture scan of live AWS accounts (SecOps plan Step 17; issue #78). Provider CSPM (Security Hub, Security Command Center) is the Baseline. [prowler](https://github.com/prowler-cloud/prowler) (Apache-2.0) adds CIS and compliance-pack scanning (SOC 2, HIPAA, PCI, ISO 27001) from CI with no stored credentials. The findings describe live weaknesses, so call it from a **private** repository: the workflow refuses a public one unless `allow-public-repo: true`, and never uploads SARIF there. Create the read-only audit role first ([docs/oidc-trust-policies.md](docs/oidc-trust-policies.md#audit-role-read-only-for-cspm-scanyml)).

```yaml
# .github/workflows/cspm.yml in a private repository
name: CSPM
on:
  schedule:
    - cron: '0 6 * * 1'   # weekly, Monday 06:00 UTC
  workflow_dispatch:

jobs:
  prod-account:
    permissions:
      contents: read
      id-token: write          # OIDC
      security-events: write   # SARIF; drop both with sarif-upload: false
      actions: read            # upload-sarif in a private repository
    uses: sparkgeo/github-actions/.github/workflows/cspm-scan.yml@<SHA>
    with:
      actions-ref: <SHA>
      role-arn: ${{ vars.AWS_CSPM_AUDIT_ROLE_ARN }}
      aws-region: ca-central-1
      compliance: cis_7.0_aws soc2_aws   # prowler <provider> --list-compliance lists the keys
      fail-on-severity: critical
      report-name: cspm-prod           # one per account when a caller scans several
    secrets:
      DEFECTDOJO_URL: ${{ secrets.DEFECTDOJO_URL }}
      DEFECTDOJO_TOKEN: ${{ secrets.DEFECTDOJO_TOKEN }}
```

The run is one prowler scan per framework list, in the prowler image pinned by digest in the `prowler` composite. It writes CSV, OCSF JSON, HTML and one compliance CSV per framework, kept as the `<report-name>-prowler` artefact. Failed checks that are not muted go to the Security tab as SARIF, under the `<report-name>-compliance` category. Each result is located at `cloud/aws/<account>/<region>/<resource>`, so a resource name reused across regions stays two alerts. prowler's own SARIF output is meant for IaC and does not do this. The gate counts failed, unmuted findings on the [gate policy](docs/gate-policy.md) scale, using prowler's own severity. `informational` never blocks. The default, `critical`, blocks only on prowler's critical findings. Tighten it once the backlog is triaged. Findings go into the Remediation SLA Table through DefectDojo ([CONTRIBUTING.md](CONTRIBUTING.md#workflow-to-sla-row)). With `DEFECTDOJO_URL` and `DEFECTDOJO_TOKEN` set, each run re-imports its OCSF files as `AWS Prowler V3` tests: one for the compliance run and one for the AI run, per `report-name`, compliance list and regions. A changed scope starts a new test, because a re-import closes findings missing from the file; close the old test in DefectDojo. The AI test holds only findings the compliance run did not already report. The product is `defectdojo-product`, else the calling repository's name. Without the secrets the import step is skipped. There is no mutelist input: record Accept and Monitor decisions in DefectDojo.

**Managed AI services** (`ai-services`, default `true`; plan Step 17 Standard). prowler refuses `--compliance` and `--service` together, so this is a second run of every `bedrock` and `sagemaker` check. Its SARIF goes under the `<report-name>-ai-services` category. In DefectDojo it is a separate test tagged `ai-service`. The table maps each requirement to the checks that enforce it: the IaC side is `iac-scan.yml` (#189, [`policies/ai/checks.txt`](policies/ai/checks.txt)) and the account side is this workflow. `tests/prowler/run.sh` checks every prowler id below against the pinned image. Vertex AI and Azure OpenAI have no account-side row until the `gcp` and `azure` providers are added.

| Requirement | checkov (`iac-scan.yml`) | prowler (`cspm-scan.yml`) |
|---|---|---|
| No public model endpoints; network isolation | `CKV_AWS_122`, `CKV_AWS_306`, `CKV_AWS_370` | `sagemaker_notebook_instance_without_direct_internet_access_configured`, `sagemaker_notebook_instance_vpc_settings_configured`, `sagemaker_models_network_isolation_enabled`, `sagemaker_models_vpc_settings_configured`, `sagemaker_training_jobs_network_isolation_enabled`, `sagemaker_training_jobs_vpc_settings_configured`, `bedrock_vpc_endpoints_configured` |
| Model invocation logging | `SPK_AI_1` | `bedrock_model_invocation_logging_enabled`, `bedrock_model_invocation_logs_encryption_enabled` |
| Encryption with a CMK | `CKV_AWS_22`, `CKV_AWS_98`, `CKV_AWS_187`, `CKV_AWS_373` | `sagemaker_notebook_instance_encryption_enabled`, `sagemaker_endpoint_config_kms_encryption_enabled`, `sagemaker_training_jobs_volume_and_output_encryption_enabled`, `bedrock_custom_model_encrypted_with_cmk`, `bedrock_imported_model_encrypted_with_cmk`, `bedrock_knowledge_base_encrypted_with_cmk`, `bedrock_prompt_encrypted_with_cmk`, `bedrock_model_invocation_job_output_encrypted_with_cmk` |
| Guardrails | `CKV_AWS_383` | `bedrock_agent_guardrail_enabled`, `bedrock_flow_guardrail_enabled`, `bedrock_guardrails_configured`, `bedrock_guardrail_prompt_attack_filter_enabled`, `bedrock_guardrail_sensitive_information_filter_enabled` |
| Host and identity hygiene | `CKV_AWS_307`, `CKV_AWS_371` | `sagemaker_notebook_instance_root_access_disabled`, `bedrock_agent_role_least_privilege`, `bedrock_api_key_no_long_term_credentials`, `bedrock_full_access_policy_attached`, `sagemaker_full_access_policy_attached` |

The AI run also reports the other Bedrock and SageMaker checks, such as Clarify, model registry and model monitor. They count toward the gate like any other finding.

### Lint Helm (kubeconform)

The PR-stage gate for Helm charts and Kustomize overlays. For each chart under `charts-dir` it runs `helm lint`, then `helm template`; for each overlay under `kustomize-dir` it runs `kustomize build`; the rendered manifests are validated against the Kubernetes API schemas with [kubeconform](https://github.com/yannh/kubeconform). The job blocks on a `helm lint` failure, a render failure (`helm template` / `kustomize build`), or any schema error (invalid fields, missing required fields, deprecated/removed API versions) — each is reported with its own distinct annotation. helm and kustomize are preinstalled on GitHub-hosted runners.

```yaml
# .github/workflows/lint.yml (add to the same file)
  helm:
    uses: sparkgeo/github-actions/.github/workflows/lint-helm.yml@<SHA>
    with:
      actions-ref: <SHA>
      charts-dir: charts            # default; '' to skip Helm
      kustomize-dir: ''             # optional; path to Kustomize overlays root
      kubernetes-version: '1.32.0'  # target cluster schema version
```

**CRDs / custom resources:** the official schema registry doesn't cover CRDs, so charts using custom resources will fail with "could not find schema". Set `ignore-missing-schemas: true` to skip kinds with no schema instead of failing on them:

```yaml
    with:
      ignore-missing-schemas: true
```

Findings are emitted as job-level error annotations naming the failing chart/overlay — rendered manifests have no source-line mapping, so inline annotations aren't possible.

For the local fast-feedback stage, copy [`examples/helm.pre-commit-config.yaml`](examples/helm.pre-commit-config.yaml) to your repo root as `.pre-commit-config.yaml` (`helm lint`) and gate it in CI with `lint-precommit.yml`.
### DAST Baseline (ZAP)

The ZAP baseline scan spiders a running application and runs passive rules only: security headers, cookie flags, information disclosure, mixed content. It sends no attack payloads, so it is safe on shared preview and staging environments and fast enough for every PR (SecOps plan Step 5). The calling repository deploys first; this workflow only needs the URL.

A preview environment that reports a GitHub deployment can trigger the scan when the deployment succeeds:

```yaml
# .github/workflows/dast.yml
on:
  deployment_status:

jobs:
  zap:
    if: github.event.deployment_status.state == 'success' && github.event.deployment.environment == 'preview'
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/dast-baseline.yml@<SHA>
    with:
      target-url: ${{ github.event.deployment_status.environment_url }}
      rules-file: .zap/rules.tsv   # optional
      fail-on-severity: high       # medium or low to tighten; none to report only
      actions-ref: <SHA>           # same SHA as above
      # runs-on: ubuntu-latest     # in a repo without the Blacksmith app
      # spider-minutes: 1          # whole minutes; timeout-minutes (default 20) caps the job
```

A service started in the same job also works: start it on `localhost` before calling the `zap-baseline` composite, because ZAP runs with `--network host`.

**Gate.** ZAP risk levels map onto `fail-on-severity` ([docs/gate-policy.md](docs/gate-policy.md)): High is `high`, Medium `medium`, Low `low`; `critical` blocks on High like `high`, and `none` only reports. A FAIL rule blocks even with `none`. Every alert at Low risk or above is a job annotation, and the job summary lists every alert with its plugin ID.

**Rules file.** The rules file uses ZAP's own baseline format, one rule per line with three tab-separated fields: `<plugin id>`, the level, then a reason (ZAP rejects a line with fewer than two tabs, and so does the gate). Run `zap-baseline.py -g gen.conf` once to get the full list. `IGNORE` drops a rule; `PASS`, `INFO` and `WARN` report it without blocking; `FAIL` blocks it whatever its risk; `<plugin ids or *>`, `OUTOFSCOPE`, `<URL regex>` drops that rule's alerts on matching URLs. On a pull request the gate reads the PR's own copy of the file, so protect it with CODEOWNERS and required code-owner review, like a `.trivyignore`.

**Reports are visible to anyone who can read the run.** The artefact (`report-name`, kept 14 days) lists URLs, alerts and response evidence from the target. In a public repository, set `upload-report: false` or scan only targets whose findings may be public. Give each call a distinct `report-name` when one run calls the workflow more than once.

```text
10036	IGNORE	(Server version header: set by the platform load balancer, tracked in INFRA-123)
10021	FAIL	(X-Content-Type-Options must always be set)
```

`tests/dast-baseline/run.sh` checks the gate against a recorded ZAP 2.17.0 report of `tests/dast-baseline/fixtures/site`, a page served with no security headers. The `dast-baseline` CI job serves that site on the runner and scans it live with the fixture rules file.


### DAST Nuclei

[nuclei](https://github.com/projectdiscovery/nuclei) runs community-maintained templates for known CVEs, exposed files and admin panels, and misconfigurations against a running application (SecOps plan Step 5). The ZAP baseline finds classes of weakness; nuclei finds specific known issues. Run both against the same preview URL.

```yaml
jobs:
  nuclei:
    if: github.event.deployment_status.state == 'success'
    permissions:
      contents: read
      security-events: write  # drop when sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/dast-nuclei.yml@<SHA>
    with:
      target-url: ${{ github.event.deployment_status.environment_url }}
      fail-on-severity: high
      actions-ref: <SHA>
    secrets:
      SCAN_HEADERS: ${{ secrets.PREVIEW_SCAN_HEADERS }}  # optional, e.g. "Authorization: Bearer ..."
```

`fail-on-severity` uses the [gate vocabulary](docs/gate-policy.md): nuclei's `critical`, `high`, `medium` and `low` map one to one, and `info` findings are reported but never block. In a repo without the Blacksmith app, set `runs-on: ubuntu-latest`.

**Templates.** The templates come from a pinned nuclei-templates release: the archive is cached by version and checked against a SHA-256 recorded in the composite on every run (a different `templates-version` needs `templates-sha256`), so a scan never picks up an unreviewed template. `templates` lists directories or files in that release; a bare name is looked up under `http/` (`cves` is `http/cves`). `tags` narrows the selection, for example `templates: cves` with `tags: wordpress`. Bump `templates-version` the way you bump any pinned tool.

**Load on shared staging.** The defaults keep a scan polite:

| Setting | Default | Effect |
|---|---|---|
| `rate-limit` | 50 requests per second | nuclei's own default is 150 |
| `concurrency` | 10 templates in parallel | nuclei's own default is 25 |
| `interactsh` | `false` | No out-of-band callbacks to ProjectDiscovery's public server; the templates that need them are skipped. Composite input only: the workflow keeps it off |

A full run of the default directories sends several thousand requests, so lower `rate-limit` for a fragile environment. Run only against environments you own; the weekly active scan (#68) is the place for heavier settings.

`tests/dast-nuclei/run.sh` checks the gate against a recorded export. The `dast-nuclei` CI job serves `tests/dast-nuclei/fixtures/site`, which deliberately exposes a `.gitmodules` file, and asserts that the high-severity `exposed-gitmodules` template finds it and fails the gate.

### DAST Virtual Patch Verify

A virtual patch (a WAF rule that blocks one CVE's exploit path while the fix waits) counts as the Step 25 **Mitigate** outcome only once it is shown to block the CVE's request. `dast-virtual-patch.yml` sends one single-request check twice: to `origin-url`, a staging copy of the service without the WAF (or with it in detect-only mode), where the check must match, and through `edge-url`, the WAF, where it must not match and must get a `block-status` (and `block-marker` when set). A pass at the edge alone could mean the check never matched anything. First, a control request (`GET edge-url`, no payload) must not get a block status: an edge that blocks the runner outright would otherwise pass. The WAF rule itself lives in the infrastructure repo.

```yaml
# .github/workflows/virtual-patch.yml  (infrastructure repo)
on:
  schedule:
    - cron: '0 6 * * *'   # daily while the outcome:mitigate ticket is open
  workflow_dispatch:
jobs:
  cve-2026-12345:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/dast-virtual-patch.yml@<SHA>
    with:
      cve: CVE-2026-12345
      edge-url: https://app.example.com
      origin-url: https://origin.staging.example.com   # never production
      template-sha256: <sha256 of the template file you read>
      block-status: '403'
      block-marker: 'vp-CVE-2026-12345'   # optional: a string only this rule's block page carries
      actions-ref: <SHA>
```

| Input | Default | Meaning |
|---|---|---|
| `cve` | required | The CVE id, e.g. `CVE-2026-12345` |
| `edge-url` | required | The public endpoint, through the WAF |
| `origin-url` | required | The same service on **staging**, without the WAF or with it in detect-only mode. Its host must differ from `edge-url`'s (`refused` otherwise). Never production: with the WAF in detect-only mode the exploit would succeed against production every day |
| `template-sha256` | `''` | SHA-256 of the nuclei-templates file for the CVE, as a reviewer read it (`sha256sum http/cves/<year>/<CVE>.yaml` from the `templates-version` archive). Required whenever the template runs |
| `payload-file` | `''` | Raw HTTP request in the calling repo, used when the templates release has no template for the CVE |
| `payload-match` | `''` | Regex a vulnerable response (status line, headers, body) matches; required with `payload-file` |
| `block-status` | `403` | Comma-separated status codes that count as blocked |
| `block-marker` | `''` | Regex the edge response must match; set it to something only the CVE rule's block page carries |
| `approved-non-get` | `false` | Lets a reviewed check that sends a request other than GET or HEAD run |
| `insecure-tls` | `false` | Skips TLS certificate checks, for a staging origin with a self-signed certificate |
| `version`, `templates-version` | `3.11.1`, `10.5.4` | nuclei and nuclei-templates releases, with `version-sha256` and `templates-sha256` for non-default ones |
| `runs-on`, `timeout-minutes` | `blacksmith-2vcpu-ubuntu-2404`, `15` | Runner label and job timeout |
| `actions-ref` | required | The SHA `dast-virtual-patch.yml` is pinned to |

The output `verdict` is one of:

| Verdict | Means | Job |
|---|---|---|
| `blocked` | the check matches the origin, and the edge answered it with a block status (and the marker) | passes |
| `not-blocked` | the check matches through the edge, or the edge answered with another status, or without the marker | fails: the rule does not work |
| `origin-not-vulnerable` | the origin answered 2xx, 3xx or 404 and the check does not match: the patch landed, so **remove the virtual patch rule** (on a first run: the check does not reproduce the CVE) | fails, so someone acts |
| `origin-error` | the origin did not answer, or answered 401, 403, 429, 5xx or another 4xx: the origin run is inconclusive; keep the rule | fails |
| `edge-error` | the edge did not answer the control request or the check (a WAF that drops the connection is not supported) | fails |
| `edge-blocks-everything` | the control request got a block status: the edge blocks the runner (bot management, IP allowlist, geo block), so a block proves nothing | fails |
| `no-check` | the pinned templates release has no template whose id is the CVE, and no `payload-file` | fails: supply `payload-file`, or a newer `templates-version` |
| `template-not-reviewed` | `template-sha256` is empty, or is not the SHA-256 of the template that would run | fails: read the template, then set `template-sha256` |
| `refused` | origin and edge share a host, or the check is unsafe (see Safety), or sends a request other than GET or HEAD without `approved-non-get: true` | fails |
| `invalid-input` | an input is malformed (CVE id, URL, status code, regex, payload file) | fails |
| `tool-error` | nuclei or the script failed before a verdict | fails |

**The check.** The template whose id is the CVE, from the pinned nuclei-templates release (`templates-version`, checked against its SHA-256 like [DAST Nuclei](#dast-nuclei)), and only the copy a reviewer read: nuclei-templates checks are community-contributed, so `template-sha256` binds the run to that file. A new CVE often has no template yet: then `payload-file`, a raw HTTP request from the advisory committed to the calling repo (`METHOD /path HTTP/1.1`, headers, blank line, body) and reviewed in the PR that adds it, with `payload-match`. Its SHA-256 goes into the evidence. A copied `Accept-Encoding` header is replaced by `identity`, so the body stays readable.

**Safety.** `edge-url` is the production endpoint, the one sanctioned exception to "active scans never target production", limited to the control request and the single reviewed check ([docs/validation.md](docs/validation.md) records the exception). Raise the change ticket and notify the MDR or MSSP first ([rules of engagement](docs/validation.md)). Behind the `template-sha256` binding, a second, line-based gate refuses a template that is not plain HTTP, sets `unsafe: true`, fuzzes, is tagged `intrusive`, `dos`, `smuggling` or `desync`, needs interactsh (off here: use `payload-file`), compares versions instead of sending the exploit, sends more than one request (`max-request: 1` and one `path` or `raw` entry), uses payloads, redirects or a raw `@` annotation, targets a URL other than `{{BaseURL}}`, or has a method it cannot read; it fails closed on anything else it cannot read. Requests go one at a time, at most one per second, with redirects and interactsh off. curl verifies both URLs' TLS certificates (nuclei does not check certificates; the control requests do) unless `insecure-tls: true`.

**Evidence.** The artefact `virtual-patch-<CVE>` holds `virtual-patch-<CVE>.json`, written on every exit path: the CVE, the check (template path, its SHA-256 and the templates release, or the payload file and its SHA-256), both URLs, the control and check statuses on each side, whether each side matched and the marker, the verdict, the message and a timestamp. Cite it on the `outcome:mitigate` ticket ([Findings and SLAs](CONTRIBUTING.md#findings-and-slas)). The stored responses are not uploaded: the origin's may hold what the exploit leaked.

`tests/dast-virtual-patch/run.sh` covers every input check, the `template-sha256` binding, one fixture per template refusal (each an exact message) and the `payload-file` path against stub servers: blocked, marker missing, a 403 that still leaks the file, an edge that blocks everything, a patched origin, an origin that answers 503, unreachable origin and edge, HEAD, and a copied `Accept-Encoding`. The `dast-virtual-patch` CI job runs the real CVE-2008-6222 template (`template-sha256` pinned) against a vulnerable stub and the same stub behind the OWASP Core Rule Set (ModSecurity, paranoia level 1): blocked, marker missing, no WAF rule, an edge that blocks everything, patch landed, origin 503, an unreviewed template and no-check. The reusable workflow itself is not called in CI: a called workflow's job runs on its own runner, which cannot reach the stubs of the calling job.

### DAST API (ZAP API scan)

Most Sparkgeo services are APIs (STAC, tile servers, ingest), so a crawler sees almost none of their surface. The ZAP API scan imports the OpenAPI, SOAP or GraphQL definition and exercises every documented operation (SecOps plan Step 5 Standard: authenticated scanning and API security testing). It runs **active** rules that send attack payloads, so point it only at preview, ephemeral or staging environments; `safe-mode: true` limits it to passive rules.

Against a preview environment:

```yaml
jobs:
  zap-api:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/dast-api.yml@<SHA>
    with:
      target-url: https://pr-${{ github.event.number }}.preview.example.com
      spec-url: openapi.yaml            # repo path, or the URL the service publishes
      fail-on-severity: high
      actions-ref: <SHA>
      # runs-on: ubuntu-latest          # in a repo without the Blacksmith app
    secrets:
      AUTH_HEADER: ${{ secrets.PREVIEW_API_AUTH_HEADER }}   # e.g. "Authorization: Bearer <token>"
```

**No preview environment.** Start the service inside the job and call the `zap-api` composite from that same job. A reusable workflow cannot add services to its own job, so this pattern uses the composite directly. ZAP runs with `--network host`, so `localhost` reaches the service:

```yaml
jobs:
  zap-api:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - name: Start the API and its database
        run: |
          docker compose -f compose.ci.yaml up -d --wait
      - uses: sparkgeo/github-actions/.github/actions/zap-api@<SHA>
        with:
          target-url: http://localhost:8000
          spec-url: http://localhost:8000/openapi.json
          auth-header: ${{ secrets.CI_API_AUTH_HEADER }}
```

A `services:` container on the job works the same way when the API ships as an image. ZAP stops the active scan after `max-scan-minutes` (default 20) and still writes its reports, so the gate runs; keep the job's `timeout-minutes` above it. The reusable workflow's job timeout defaults to 30 minutes, and it queues a second scan of the same API from the same workflow and ref rather than cancelling the running one, because a cancelled active scan can leave half-written test data behind.

**Authentication.** `AUTH_HEADER` (or the composite's `auth-header`) is a `Header-Name: value` pair. It reaches ZAP through the `ZAP_AUTH_HEADER` environment variables, never the command line. It is masked in logs and sent only to hosts whose name contains the target's host name (ZAP's own match: `10.0.0.1` also matches `10.0.0.12`), on any port. A definition fetched from a host such as `api.example.com.s3.amazonaws.com` for target `api.example.com` gets the header too: keep `spec-url` on the target, in the repository, or on a host whose name does not contain the target's. Login flows that need more than a static header (form login, OAuth code flow) are not covered; mint a token in an earlier step and pass it as the header.

**Gate and rules file.** These work as for the baseline scan: ZAP risk against `fail-on-severity`, and a ZAP rules file (checked before the scan) to IGNORE, downgrade (PASS/INFO/WARN), FAIL or scope (OUTOFSCOPE) single rules. Any rules file also makes `zap-api-scan.py` run every active rule (its Default Policy) instead of its smaller API-Minimal policy, so scans take longer. The API scan's JSON report covers every host in the ZAP session, such as the host a remote definition was fetched from. Only alerts at `target-url`'s origin count, as in ZAP's own summary; scheme and host case and default ports are normalised, and `:8082` does not match `:80823`. A report with nothing at that origin fails the job, because nothing there was scanned. This matters for SOAP: ZAP scans the endpoints the WSDL names, not `target-url`, so before the scan the action fails when a WSDL endpoint, or a WSDL URL, is not at `target-url`'s origin. A WSDL URL is fetched from the runner for that check, without the auth header. Reports are an artefact kept 14 days; in a public repository set `upload-report: false` unless the findings may be public.

The `dast-api` CI job starts `tests/dast-api/fixtures/app.py`. Its one operation answers a quote with a MySQL syntax error, but only when the `X-Fixture-Token` header is present. The job scans it with that header and asserts that ZAP reports SQL Injection (High) and fails the gate. The job first checks that the operation answers 401 without the header, so the finding proves the header was sent. It also checks that a malformed `auth-header` fails before ZAP starts.

### DAST Scheduled (weekly active scan)

PR-time scans test the code being changed. New ZAP rules and nuclei templates land every week, and a deployed service drifts (configuration, host packages). A weekly active scan of staging catches both without a new commit (SecOps plan Step 5 Advanced). The ZAP full scan and the API scan send attack payloads, so they must only ever target non-production environments.

```yaml
# .github/workflows/dast-weekly.yml
on:
  schedule:
    - cron: '0 3 * * 1'
  workflow_dispatch:

jobs:
  dast:
    permissions:
      contents: read
      issues: write            # tracking issue; drop with open-issues: false
      security-events: write   # nuclei SARIF
    uses: sparkgeo/github-actions/.github/workflows/dast-scheduled.yml@<SHA>
    with:
      target-url: https://staging.example.com
      spec-url: https://staging.example.com/openapi.json   # optional: adds the ZAP API scan
      production-pattern: '(^|[.-])(prod|production|live)([.-]|$)|^www\.|^api\.example\.com$'
      actions-ref: <SHA>
      # runs-on: ubuntu-latest   # in a repo without the Blacksmith app
    secrets:
      AUTH_HEADER: ${{ secrets.STAGING_SCAN_AUTH_HEADER }}
```

**Production guard.** A `guard` job runs before any scan. A target, or a `spec-url` URL, is scanned only when its host matches `staging-pattern` and does not match `production-pattern`; both are case-insensitive regular expressions. `staging-pattern` is an allowlist: the default admits hosts with a `staging`, `stage`, `stg`, `dev`, `test`, `qa`, `uat`, `preview` or `sandbox` label, `localhost` and `127.*`, so an apex domain, an unknown label or a public IP is refused. Set it to your staging hosts. `production-pattern` refuses hosts with a `prod`, `production` or `live` label and hosts starting with `www.`, even when the allowlist matches; add your real production hostnames. The scans never start on a refusal. `target-url` must be an origin with no path: the ZAP full scan resets the target to `scheme://host/` and attacks every path on the host, so a path would not narrow it. The guard checks the host name only: it does not resolve DNS or follow redirects, so a staging name that points at production is not caught. The guard job also fails when `max-scan-minutes` is not at least 10 below `timeout-minutes`, since the runner would kill the scan before ZAP writes its report.

**Jobs.** After the guard, three jobs run in parallel, all report-only:

- the ZAP full scan (spider for up to 5 minutes, then active rules until `max-scan-minutes`);
- the ZAP API scan, only when `spec-url` is set;
- nuclei with the pinned templates.

A second scheduled run against the same target queues behind a running one instead of cancelling it. To scan several targets in one run (a matrix, or several calls), give each call its own `report-name`, so their artefacts do not collide. The `report` job then combines the results on the [gate policy](docs/gate-policy.md) scale and fails the run at or above `fail-on-severity`:

- ZAP High is `high`, and `critical` blocks on it too.
- ZAP alerts go through the same rules file and target filter as the zap-baseline gate.
- ZAP alerts and nuclei findings outside the target's origin are dropped. Each URL a ZAP alert names is its own finding, so a new URL for a rule already tracked is reported as new; the counts are per URL. The same finding from the full scan and the API scan counts once.
- A FAIL rule blocks, and is tracked, whatever the severity and even with `fail-on-severity: none`, as in the zap-baseline gate. A PASS, INFO or WARN rule keeps a finding out of the tracking issue.
- A scan whose results are missing fails the report rather than shrinking it. An empty nuclei export means no findings.

**Tracking issue.** With `open-issues: true` in a private repository, High and Critical findings open one issue per target host. It is titled `DAST scheduled scan: <host>` (with `:<port>` when the port is not the default) and labelled `dast-scheduled`, `security-finding` and `sla:high`. Each run rewrites its body with the current list. When a finding appears that the issue has not listed before, the run also comments, so watchers are notified. Close the issue once nothing remains. In a public repository the step only warns: an issue there would publish the findings. For the same reason nuclei uploads SARIF to the Security tab only in a private repository.

**Evidence.** Every report (ZAP full, ZAP API, nuclei and the combined High and Critical list) is uploaded with `retention-days` (default 90). The nuclei export has its `curl-command` field removed, since that field carries the `AUTH_HEADER` value for header names nuclei does not redact. Anyone who can read the repository can download the reports and read the job summary, so the guard job fails in a public repository unless `allow-public-repo: true` is set; issues and SARIF stay off there either way.

`tests/dast-scheduled/run.sh` checks against recorded results and a fake `gh`:

- the guard, including userinfo, ports, a trailing dot, a bad pattern and an empty one;
- the combined report: severity mapping, rules file, missing or empty results, target filter for ZAP and nuclei;
- the issue logic: no issue in a public repository, open once, update quietly, comment on a new finding, one issue per host;
- that every scan job needs the guard job.

The `dast-scheduled` CI job runs a live ZAP full scan of the baseline fixture site through the report composite.

**Strix.** `strix: true` adds a Strix job (deep mode) after the guard, with the same composite as [`dast-strix.yml`](#dast-strix-autonomous-pentest-agent). Pass `LLM_API_KEY`, and `DAST_TEST_USER` and `DAST_TEST_PASSWORD` for the test account; `max-scan-minutes` bounds it too. Its findings go to their own `DAST Strix: <host>` tracking issue and never fail the run: a model found them (security-agent rule 5).

### DAST Strix (autonomous pentest agent)

ZAP and nuclei match known patterns. [Strix](https://github.com/usestrix/strix) has a model drive a browser, an intercepting proxy and a shell in a Docker sandbox, chain requests, and write up each finding with a proof of concept (SecOps plan Step 20 Standard, issue #188). It runs between the annual human pen tests, against staging only: its exploits change state. Read [docs/dast.md](docs/dast.md#strix-autonomous-pentest-agent) before the first run: scope, state changes, the test account, egress and cost.

```yaml
# .github/workflows/strix.yml
on:
  pull_request:
  workflow_dispatch:

jobs:
  strix:
    permissions:
      contents: read
      issues: write            # tracking issue; drop with open-issues: false
      security-events: write   # SARIF; drop with sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/dast-strix.yml@<SHA>
    with:
      target-url: https://staging.example.com
      production-pattern: '(^|[.-])(prod|production|live)([.-]|$)|^www\.|^api\.example\.com$'
      actions-ref: <SHA>
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
      DAST_TEST_USER: ${{ secrets.STRIX_TEST_USER }}
      DAST_TEST_PASSWORD: ${{ secrets.STRIX_TEST_PASSWORD }}
```

Do not make this a required check. It is advisory by default (`gating: false`, security-agent rule 5): a model found the findings. Create a `strix` environment in the calling repository with its own `LLM_API_KEY` (rule 2); until then GitHub creates it unprotected on the first run. The `guard` job refuses production hosts as `dast-scheduled.yml` does, refuses a public repository unless `allow-public-repo: true`, refuses `pull_request_target`, and skips fork pull requests. Register the agent in the calling repository's `docs/ai-agents.md`, as this repository does.

`tests/strix/run.sh` checks `report.py` and `issue.sh` against a recorded run and a fake `gh`. The `strix-workflow` job in `ci-ai.yml` runs the workflow end to end with `tests/strix/fake_strix.py` in place of the CLI, which also checks the sandbox network's egress allowlist from a container; no model is called.

### Supplier SBOM Intake (cve-bin-tool, Dependency-Track)

Our own SBOMs cover code we build. Software we install or ship from vendors (an on-premises appliance, a desktop SDK, a commercial plug-in) is a larger supply-chain risk and usually less visible. The Step 30 contract clause makes vendors deliver an SBOM, and VEX where they have it; this workflow is where the delivery lands (SecOps plan Step 2 Standard).

```yaml
# .github/workflows/intake.yml in a vendor-intake repository
on:
  workflow_dispatch:
    inputs:
      supplier: { required: true }
      version: { required: true }
      sbom-path: { default: '' }
      artefact-path: { default: '' }
      vex-path: { default: '' }

jobs:
  intake:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/supplier-sbom.yml@<SHA>
    with:
      supplier: ${{ inputs.supplier }}
      version: ${{ inputs.version }}
      sbom-path: ${{ inputs.sbom-path }}          # the vendor's SBOM, committed with the delivery
      artefact-path: ${{ inputs.artefact-path }}  # when no SBOM arrived
      vex-path: ${{ inputs.vex-path }}            # the vendor's VEX, if any
      actions-ref: <SHA>
    secrets:
      DTRACK_API_KEY: ${{ secrets.DTRACK_API_KEY }}
```

- The vendor's SBOM is validated against the CycloneDX schema (SPDX JSON is converted with syft first). With no SBOM, cve-bin-tool builds one from the binary, marked as generated by us.
- The SBOM, and any VEX, are kept as the artefact `supplier-sbom-<supplier>-<version>`, also when a later step fails.
- With the variable `DTRACK_URL` (https) and the secret `DTRACK_API_KEY` set, a separate job uploads the SBOM to Dependency-Track under the parent project `Suppliers`, which must exist. A vendor's CycloneDX VEX is uploaded after the BOM is processed, with its `not_affected` claims set to `in_triage` for review unless `vex-trust: accept`.

Setup, the VEX policy, pinned tools and tests: [docs/sbom.md](docs/sbom.md).

### Pipeline and Platform Posture (poutine, Legitify)

`zizmor` and `actionlint` lint the workflow files in a pull request. poutine reads pipeline definitions as a whole: it follows untrusted input into a shell, flags privileged jobs that check out and run PR code, self-hosted runners reachable from forks, and actions that cannot be pinned. It covers GitHub Actions, GitLab CI, Azure Pipelines and Tekton. Legitify reads the platform settings around the files (SecOps plan Step 35 Standard). poutine v1.1.6 recognises only `actions/checkout`, so a pull-request-head checkout through `useblacksmith/checkout` is invisible to `untrusted_checkout_exec`; zizmor `dangerous-triggers` covers that trigger at PR time.

```yaml
# .github/workflows/posture.yml in the org's .github repository
on:
  schedule:
    - cron: '0 5 * * 1'  # weekly
  workflow_dispatch:

jobs:
  posture:
    permissions:
      contents: read
      security-events: write
    uses: sparkgeo/github-actions/.github/workflows/pipeline-posture.yml@<SHA>
    with:
      scope: org            # or repo
      fail-on-severity: none   # findings go to the Step 25 queue; high (errors), medium or low to gate
      actions-ref: <SHA>    # same SHA as above
    secrets:
      POSTURE_TOKEN: ${{ secrets.POSTURE_TOKEN }}
```

`POSTURE_TOKEN` is needed only for `scope: org` and for Legitify. For poutine, use a GitHub App installation token or a fine-grained token with read-only access to metadata and contents. Legitify v1.0.11 does not accept fine-grained tokens: its full analysis needs a classic token with `admin:org`, `read:enterprise`, `admin:org_hook`, `read:org`, `repo` and `read:repo_hook`, and those scopes grant write. Enabling Legitify therefore hands an org-admin token to an unmaintained binary, which is a further reason it is off by default. Without `security-events: write` the upload fails; the job still passes but warns and says so in the summary. With `scope: org` the findings stay in the job summary (per rule and per repository) and are not uploaded: poutine writes one SARIF run per repository, and their locations are files in other repositories. The job summary and log still name every scanned repository and its flaws, so run `scope: org` only from a private repository that only the security team can read. The job summary counts poutine findings by rule and names the zizmor audit that already blocks the same flaw at PR time (for example `injection` and `template-injection`), so the weekly finding is not ticketed twice.

Legitify is behind `run-legitify: false`. Its last release is v1.0.11 (July 2024) and it has had no commit since September 2024, which fails the plan's own abandonware rule (Step 3). OpenSSF Allstar (#34) and the org ruleset checks (#84) are the maintained route for the settings it covers. Revisit if Legitify resumes or a maintained fork appears.

`tests/poutine/fixtures/repo` holds a workflow with a PR-title injection and a `pull_request_target` job that checks out the PR head. `tests/poutine/run.sh` asserts poutine reports both and checks the summary and the `fail-on-severity` mapping. The `pipeline-posture` CI job also runs the composite on this repository.

### End-of-Life Check (endoflife.date)

Renovate and Dependabot move package versions; nothing tells a team that the Python, Node.js, Go or PostgreSQL line under them stopped receiving security fixes. This check compares each detected runtime with its [endoflife.date](https://endoflife.date) cycle (SecOps plan Step 3 Standard; a production runtime past end of life is a High finding under Step 25).

```yaml
# .github/workflows/eol.yml
on:
  schedule:
    - cron: '0 7 1 1,4,7,10 *'  # quarterly
  workflow_dispatch:

jobs:
  eol:
    permissions:
      contents: read
      issues: write  # private repos only; drop with open-issues: false
    uses: sparkgeo/github-actions/.github/workflows/eol-check.yml@<SHA>
    with:
      production: true           # false makes an end-of-life runtime Medium
      products: django:4.2       # optional; frameworks are not detected
      actions-ref: <SHA>         # same SHA as above
```

| Source | Read as |
|---|---|
| `.python-version` | `python` |
| `pyproject.toml` `requires-python` | `python`, lowest allowed version (`<3.13,>=3.10` is 3.10) |
| `.nvmrc`, `package.json` `engines.node` | `nodejs`; for a range, the lowest allowed version (aliases such as `lts/iron` are skipped) |
| `go.mod` `go` | `go` |
| Dockerfile `FROM` | `python`, `node`, `golang`, `postgres`, `redis`, `nginx`, `alpine`, `ubuntu`, `debian`, `ruby`, `php`, `mysql`, `mariadb`, `mongo`, `eclipse-temurin`, `rabbitmq`, `elasticsearch` images with a numeric tag |
| `.tool-versions` | each tool, by its endoflife.date name (`golang`, `node`, `postgres`, `mongo` and `java` are mapped to `go`, `nodejs`, `postgresql`, `mongodb` and `eclipse-temurin`) |

A version past its cycle's end-of-life date is an error annotation and one issue per product cycle, titled `End of life: <product> <cycle>`; later runs update that issue (body and `sla:` label) instead of opening another. Issues are opened only in a private repo ([findings labels](docs/findings-labels.md)); in a public repo the finding stays in the annotations and the job summary. A version within `warn-days` is a warning annotation only. The job does not fail; the issue carries the finding to its SLA. Each request is tried three times and each response is cached; when the API (in beta) is still unreachable the cached response is used, and with nothing cached the version is reported `unknown` (the summary's Response column and `unknown-count` show it). GitHub evicts a cache unused for 7 days, so a quarterly run seldom has one. A malformed `pyproject.toml` or `package.json` is a warning and is skipped. `products` entries replace detection for the product they name. `tests/eol-check/run.sh` checks detection, classification and its date boundaries, malformed manifests, the cache fallback and the issue upsert (severity change, closed issues, public repos) against recorded responses and a fake `gh`.

### Malicious Package Check (GuardDog)

`osv-scanner` and the reputation check only know a package someone has already reported (OSV `MAL-*`). GuardDog reads the package itself: install hooks that download and run code, obfuscated payloads, reads of environment variables sent to the network, typosquats of popular names, and maintainer email domains that have expired. It catches the package published an hour ago that no feed lists yet (SecOps plan Step 3 Standard).

```yaml
# .github/workflows/malicious-packages.yml
on:
  pull_request:
    paths:
      - '**/requirements*.txt'
      - '**/poetry.lock'
      - '**/uv.lock'
      - '**/package-lock.json'
      - '**/pnpm-lock.yaml'
      - '**/yarn.lock'
      - '**/go.mod'
      - '.guarddog-allowlist.yml'
  schedule:
    - cron: '0 6 * * 1'  # weekly full scan

jobs:
  guarddog:
    permissions:
      contents: read
      security-events: write  # drop when sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/malicious-package-check.yml@<SHA>
    with:
      fail-on-severity: high          # critical | high | medium | low | none (high = GuardDog high_risk)
      actions-ref: <SHA>     # same SHA as above
```

On a pull request only the `name@version` pairs added or changed against the base are verified; a scheduled or manual run verifies every pinned package. GuardDog downloads each package from its registry and gives it a label: `no_risks_detected`, `low`, `suspicious` or `high_risk`. A package at or above `fail-on-severity` gets an inline `::error` on its lockfile line and fails the job. So does a package GuardDog could not analyse (a download or analysis error), unless `fail-on-severity` is `none` or a reviewer allowlists the rule `unanalysed` for it. So does a listed pin GuardDog returns no result for (a failed registry lookup, a version that is not published). Lockfile entries from repository code or git (workspace members, git, file and link sources, a go.mod `replace` to a local directory) are skipped with a notice and counted in `skipped-count`; a go.mod `replace` to another module verifies that module. A pin from a private index, private registry or tarball URL is never looked up on the public registry: it is reported as unanalysed with its origin, and blocks unless a reviewer allowlists the rule `unanalysed` for it. `requirements*.txt` `-r`/`-c` includes are followed; an include outside the repository, written as a URL or with a variable, or missing, fails the listing. A `requirements*.txt` line with no `==` pin, or a lockfile that yields no pins (an unsupported format), gets a warning: nothing in it was verified. The GuardDog lock holds wheels for Python 3.12 on x86_64 Linux only. Call the workflow from `pull_request`: it refuses `pull_request_target`, which checks out the base branch.

A blocking package is cleared only by a person. They add one entry per rule shown in the job summary to `.guarddog-allowlist.yml` in the same PR. The gate reads the file from the PR head, so until CODEOWNERS protects it (#84) a reviewer must check any allowlist change in the PR itself: every exception the PR adds gets a warning on its line and is listed in the job summary. Every field except `reason` is required. The file is parsed only when the gate runs (a lockfile changed or `vsix-paths` is set); an entry with a missing field then fails the job.

```yaml
# .guarddog-allowlist.yml
exceptions:
  - package: some-lib@2.4.1            # exact name@version; a new version needs a new review
    rule: threat-process-spawn-silent  # GuardDog rule from the job summary
    reviewer: "@alice"
    date: 2026-10-15
    reason: spawns its own bundled helper; source read, no network
    # ecosystem: npm                   # optional: pypi, npm, go or vsix; without it the entry matches any registry
```

An allowlisted package is still reported, as a suppressed result in the Security tab. `.vsix` files (the IDE extension allowlist, Step 33) are scanned by setting `vsix-paths`; their allowlist key is `publisher.name@version+sha256.<first 16 hex of the file>` from the extension manifest (the file path in place of `publisher.name@version` when it has none), shown in the job summary, so a rebuilt file needs a new review. `pnpm-lock.yaml` v5 and Bun lockfiles are not read; `package-lock.json` v1 to v3 are. `tests/guarddog/fixtures` holds a PyPI package whose `setup.py` downloads and runs code on install and an npm package whose `postinstall` does the same; `tests/guarddog/run.sh` checks the gate against GuardDog's scans of them and synthetic results, `tests/guarddog/packages.sh` checks the lockfile listing offline, and the `guarddog` CI job runs the composite on a clean lockfile and on a fixture extension that must block.

### K8s Scan (trivy on Helm / Kustomize)

The PR-stage security gate for deployment packages, next to [Lint Helm](#lint-helm-kubeconform) (schema validity). Runs [trivy](https://trivy.dev) three ways in one job: Kubernetes misconfiguration checks (NSA/CISA hardening, `KSV-*` rules) on every Helm chart under `charts-dir` and every rendered Kustomize overlay under `kustomize-dir` (found the same way as Lint Helm and K8s Policy: any depth, vendored subcharts and Kustomize Components skipped); secret detection on chart sources (values files, templates) and rendered overlays; and a vulnerability scan of every container image the rendered manifests reference. Findings are inline PR annotations on Helm templates (job-level for rendered overlays and images), summarised in the job, uploaded as SARIF, and the job blocks per `fail-on-severity` (default `high`). Image CVEs are scored on CVSS by the shared `severity-gate`, as in Container Scan; misconfigurations have only trivy's label (see [gate policy](docs/gate-policy.md)). A secret blocks unless `fail-on-severity` is `none`. A chart or overlay that fails to render, a failed trivy run, or an image that cannot be pulled always fails the job; finding nothing to scan fails unless the gate is `none`.

```yaml
# .github/workflows/k8s-scan.yml
name: K8s Scan
on: [pull_request]
permissions:
  contents: read
  security-events: write   # SARIF upload
jobs:
  trivy:
    uses: sparkgeo/github-actions/.github/workflows/k8s-scan.yml@<SHA>
    with:
      actions-ref: <SHA>          # pin to the SAME SHA so the composite is immutable too
      charts-dir: charts          # default; a single chart directory also works
      # kustomize-dir: deploy/overlays
      # fail-on-severity: high    # default
      # ignore-unfixed: true      # skip CVEs with no fix yet
```

**Images.** References are collected from `helm template` / `kustomize build` output, so whatever `values.yaml` or `images:` pins is what gets scanned. Public registries (Docker Hub, GHCR, GCR, ECR Public) need nothing. For a private registry the login must happen before the scan in the same job, which a reusable workflow cannot do: use the composite directly instead (`aws-oidc-auth` + `aws ecr get-login-password | docker login`, then `uses: sparkgeo/github-actions/.github/actions/k8s-scan@<SHA>`). An image that cannot be pulled fails the job (it would otherwise pass unscanned). `scan-images: false` turns the image stage off.

**Accepted risks.** A `.trivyignore` at the repo root (one `KSV-xxxx` or `CVE-xxxx` per line, with an expiry comment) is applied to every stage. Inline, Helm templates also accept `# trivy:ignore:KSV-0014` on the offending line.

**Renovate for image tags.** Trivy gates what is pinned; Renovate keeps it current. For charts that pin tags in `values.yaml`, enable the `helm-values` manager and, for a private registry, give Renovate credentials in its own host configuration (`hostRules` in the self-hosted or app settings, never a token in `renovate.json`; see Renovate's private registry docs):

```json
{
  "helm-values": { "enabled": true },
  "kustomize": { "enabled": true }
}
```

### Container Lint (hadolint)

The pre-build gate for Dockerfiles. [hadolint](https://github.com/hadolint/hadolint) parses the Dockerfile into an AST and checks it against Docker best practices and the CIS Docker Benchmark, running shellcheck on every `RUN` line. No image build and no Docker daemon, so it is fast enough for pre-commit. The composite adds one check hadolint does not have: every `FROM` must be pinned by digest.

```yaml
# .github/workflows/container-lint.yml  (in each consuming repo)
name: Container Lint
on: [pull_request]
jobs:
  hadolint:
    uses: sparkgeo/github-actions/.github/workflows/container-lint.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # for SARIF upload; without it set sarif-upload: false
    with:
      actions-ref: <SHA>
      fail-on-severity: high   # default: hadolint 'error'; 'medium' adds warnings such as DL3007 (:latest)
```

**Severity.** `high` blocks on hadolint `error` findings, `medium` on `warning` (this is where `DL3007` `:latest` and `DL3013` unpinned `pip install` live), `low` on `info` and `style`, `none` reports only. Every finding is annotated whatever the threshold.

**Digest pinning.** Independent of severity: with `require-digest-pin: true` (default) any `FROM` that is not `image:tag@sha256:<64 hex>` fails the job. The check reads the Dockerfile as Docker does: line continuations, the `escape` directive, keywords in any case, `--platform=` and other flags, and heredoc bodies skipped (a `from x import y` line in a `RUN <<EOF` is not a `FROM`). Stage aliases (`FROM build`, case-insensitive) and `scratch` are exempt. `$VAR`, `${VAR}` and `${VAR:-default}` are filled from the `ARG` defaults declared before the first `FROM`, the only ones a `FROM` can see. A `FROM` with a variable that has no such default passes only if the digest is written in the line. Renovate's `dockerfile` manager with `pinDigests: true` keeps the digests current ([`docs/dependabot.md`](docs/dependabot.md), #86).

**Base images.** The plan (Step 6 Standard) makes Wolfi the default minimal glibc base, built in our own pipeline with `apko` (and `melange` for packages Wolfi lacks), so the image comes from open packages and nothing depends on a vendor registry's free tier. distroless and Alpine remain the Baseline options. Chainguard's `cgr.dev/chainguard/*` images are the commercial build of the same base: fine with a subscription, but note the lock-in the plan records (pricing, and which tags stay free). Every option is pinned by digest the same way.

```dockerfile
# Wolfi image built with apko and pushed to our registry (default)
FROM ghcr.io/<org>/python-wolfi:3.12@sha256:<digest> AS build
# Baseline alternative
FROM gcr.io/distroless/python3-debian12@sha256:<digest>
```

**Suppressing a rule.** Inline, above the instruction, with a reason in a comment; `ignore-rules` disables a rule for the whole run and should be rare:

```dockerfile
# Build tool only; version floats with the base image on purpose.
# hadolint ignore=DL3008
RUN apt-get install -y make
```

**Files.** `dockerfile-pattern` (default `**/Dockerfile*,**/*.dockerfile`) also searches hidden directories such as `.devcontainer/`. It skips `.git/`, the composite's own checkout and files that match the pattern but are not Dockerfiles (`*.dockerignore`, `*.j2`, `*.tmpl`, `*.tpl`, `*.template`, `*.md`, `*.txt`, backups).

**Pre-commit hook.** Same tool locally; the digest check runs only in CI.

```yaml
repos:
  - repo: https://github.com/hadolint/hadolint
    rev: v2.15.1
    hooks:
      - id: hadolint-docker
        args: [--failure-threshold, error]
```

### K8s Policy (conftest)

The PR-stage org-policy gate for Helm charts and Kustomize overlays. `kubeconform` (above) checks that manifests are valid; `trivy config` checks generic hardening; this gate enforces rules that are specific to Sparkgeo and cannot be expressed in either. Each chart under `charts-dir` is rendered with `helm template`, each overlay under `kustomize-dir` with `kustomize build`, and the rendered manifests are evaluated with [conftest](https://www.conftest.dev/) (OPA/Rego). Any `deny` fails the job; every deny is an error annotation and a row in the job summary. See [ADR 0001](docs/adr/0001-k8s-policy-engine.md) for the conftest vs. kyverno decision.

```yaml
# .github/workflows/lint.yml (add to the same file)
  k8s-policy:
    uses: sparkgeo/github-actions/.github/workflows/k8s-policy.yml@<SHA>
    with:
      actions-ref: <SHA>
      charts-dir: charts            # default; '' to skip Helm
      kustomize-dir: ''             # optional; path to Kustomize overlays root
      # fail-on-severity: high      # default; medium also blocks on warn, none reports only
      # runs-on: ubuntu-latest      # without the Blacksmith GitHub App
```

The gate fails when a chart or overlay does not render, and when `charts-dir` and `kustomize-dir` find nothing to check, whatever `fail-on-severity` says. Vendored subcharts (`<chart>/charts/<sub>`) render with their parent, and Kustomize `Component` files are skipped.

**Bundled policies** ([`.github/actions/k8s-policy/policies/`](.github/actions/k8s-policy/policies)) apply to every container, including init containers, of `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `Job`, `CronJob` and Argo `Rollout`. Other custom resources are not checked:

| Policy | Rule |
|---|---|
| Approved registries | Image repository (host and path, without tag or digest) must match one of `ghcr.io/sparkgeo/**`, `cgr.dev/chainguard/**`, `*.dkr.ecr.*.amazonaws.com/**`. Another owner's `ghcr.io` image is denied. Bare names (`nginx`) resolve to `docker.io/library/nginx` and are denied |
| Pinned images | Image must carry a tag other than `latest`, or a digest |
| Resources | `resources.requests.cpu`, `resources.requests.memory` and `resources.limits.memory` must be set (a CPU limit is left to the team) |
| Non-root | `securityContext.runAsNonRoot: true` on the pod or the container (container-level `false` overrides); `runAsUser: 0` is denied |
| Not privileged | `securityContext.privileged: true` and `allowPrivilegeEscalation: true` are denied |
| No node access | `hostNetwork`, `hostPID` or `hostIPC: true`, `hostPath` volumes, and added capabilities other than `NET_BIND_SERVICE` are denied |
| Registry override | A `k8s_policy.allowed_registries` that is not a list (an empty key reads as `null`) is denied instead of switching the rule off |

**Overriding the registry list:** add a data file in the calling repo and point `data-path` at its directory. An entry with a `/` is a glob over the repository (`*` is one path segment, `**` any number); an entry without one matches the registry host alone and allows everything on it. The list replaces the defaults.

```yaml
# .k8s-policy/config.yaml
k8s_policy:
  allowed_registries:
    - "ghcr.io/sparkgeo/**"
    - "123456789012.dkr.ecr.*.amazonaws.com/**"   # your account only
```

`data-path` and `policy-path` are read from the PR's own checkout, so a PR can widen the list in the same change that needs it. Put them under CODEOWNERS (for example `/.k8s-policy/ @sparkgeo/security-team`) so such changes need a security review.

```yaml
    with:
      data-path: .k8s-policy
```

**Adding repo-specific rules:** put Rego files in a directory and set `policy-path`. They are evaluated alongside the bundled set in every namespace (`--all-namespaces`), so any `package` name works except `main`: the bundled rules and helpers (`containers`, `subject`, `allowed_registries`) live there, and a rule of the same name in your file would merge with or conflict with them. `deny contains msg if { ... }` is `high` and blocks at the default; `warn contains msg if { ... }` is `medium` and blocks only at `fail-on-severity: medium` or lower.

**Local run:** `helm template release charts/my-chart | conftest test --all-namespaces -p <path-to>/.github/actions/k8s-policy/policies -` (conftest picks the parser from the file extension, so pipe to `-` rather than using `<(...)`).

The bundle is versioned with this repo: `actions-ref` selects both the composite and the policies, so a consumer pinned to a SHA never picks up a new rule unnoticed. If the rules later need to be applied in-cluster (Gatekeeper/Kyverno) or by other tooling, extract `policies/` to its own repo and keep the same package layout.

Findings are emitted as job-level error annotations naming the chart/overlay and the `Kind/name container <name>` — rendered manifests have no source-line mapping, so inline annotations aren't possible.

### SAST Pre-commit (semgrep)

The fast SAST tier. [semgrep](https://semgrep.dev) matches code against rule packs in seconds: the same rules run as a pre-commit hook on the developer machine and in CI so a PR from someone without the hook is still gated. The deep data-flow tier is CodeQL (`sast-scan.yml`, #19).

```yaml
# .github/workflows/sast.yml  (in each consuming repo)
name: SAST
on: [pull_request]
jobs:
  semgrep:
    uses: sparkgeo/github-actions/.github/workflows/sast-precommit.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # required for SARIF upload
      # actions: read          # private repos: upload-sarif reads the workflow run
    with:
      actions-ref: <SHA>
      config: p/default        # or p/python, p/owasp-top-ten, a local rules path, comma-separated
      fail-on-severity: high   # semgrep ERROR; 'medium' adds WARNING
```

**Rule packs.** `p/default` auto-selects by language and is the default. Targeted packs: `p/python`, `p/javascript`, `p/typescript`, `p/golang`, `p/java`, `p/django`, `p/flask`, `p/react`, `p/owasp-top-ten`. Registry packs are fetched from `semgrep.dev` at scan time (metrics and the version check are off); a path to local rules works offline. `auto` logs the project URL with the registry; prefer a named pack.

**Severity.** semgrep rules use the legacy levels (ERROR, WARNING, INFO) or the newer ones (CRITICAL, HIGH, MEDIUM, LOW). `critical` blocks on CRITICAL, `high` (default) also on ERROR and HIGH, `medium` also on WARNING and MEDIUM, `low` also on INFO and LOW; `none` reports only. INVENTORY and EXPERIMENT results are not findings. A scan that covers no files fails unless the threshold is `none`, so an over-broad `exclude` or `.semgrepignore` cannot pass the gate silently: put `.semgrepignore` under CODEOWNERS, since a PR can edit it. Registry packs are not pinned, so rule content can change between runs; vendor the rules and pass a local path for a reproducible gate.

**Ignoring.** Semgrep's built-in ignore list skips `tests/`, `vendor/`, `node_modules/`, minified files and more. A `.semgrepignore` at the repo root replaces those defaults, so start it with `:include .gitignore`. Inline: append `# nosemgrep: <rule-id>` to the line with a reason in a comment.

**Pre-commit hook.** Same tool and pack locally:

```yaml
repos:
  - repo: https://github.com/semgrep/pre-commit
    rev: v1.188.0
    hooks:
      - id: semgrep
        args: [--config, p/default, --error, --metrics, "off", --skip-unknown-extensions]
```

**Install.** semgrep publishes no standalone binary, so the composite installs from PyPI with `pip install --require-hashes --no-deps` against `.github/actions/semgrep/requirements.txt`, a complete hash-locked set of semgrep and its dependencies. The lock overrides semgrep's `mcp==1.29.0` pin with a patched mcp; the header of the file gives the `uv pip compile` command to regenerate it. Bumps come from the central Renovate runner (#86).

**Engine (#314).** `engine: opengrep` runs [Opengrep](https://github.com/opengrep/opengrep), the LGPL-2.1 fork of the Semgrep CE engine with the same CLI, rule syntax and output, instead of semgrep. The composite downloads the pinned release binary (`opengrep-version`, default 2.1.0) and checks it against the SHA-256 recorded in its `KNOWN` table. With the default `config` it scans with [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) at tag v2.10.2, fetched by tag and checked against commit `83144bd2`. Registry packs (`p/...`, `r/...`) and `auto` are Semgrep features: with Opengrep they fail the step, so pass local rule paths. The runner downloads from `github.com` (the Opengrep release) and `gitlab.com` (the rules); allow both where egress is filtered. Only the x86 binary is exercised in this repository's CI; the aarch64 hash is GitHub's asset digest, not yet run. `sast-precommit.yml` takes `engine` and always installs the default Opengrep version. `semgrep` stays the default until a side-by-side run on two real repositories shows comparable findings.

**Severity with sast-rules.** GitLab rules keep the real rating in `metadata.security-severity` (Critical, High, Medium, Low, Info) and a lower legacy level in `severity` (for example `pickle.loads` is WARNING with security-severity High). With `engine: opengrep` the gate takes the higher of the two, so the default `high` threshold blocks those findings. The semgrep engine keeps ranking by `severity` alone, so existing callers see no change. Some sast-rules are audit rules rated High: `python/exec/rule-subprocess-call` flags any `subprocess` call with a variable argument, even a list without `shell=True`. Expect more blocking findings than with `p/default`; the side-by-side run will show how many.

| Engine | Engine licence | Default rules | Rules licence |
|---|---|---|---|
| `semgrep` | Semgrep CE, LGPL-2.1 | registry packs (`p/default`), fetched unpinned at scan time | Semgrep Rules License v1.0 since December 2024: internal use only, not open source |
| `opengrep` | Opengrep, LGPL-2.1 | GitLab sast-rules v2.10.2: `c`, `csharp`, `go`, `java`, `javascript`, `python`, `scala` and `rules/lgpl` | open source, per file header: MIT (`csharp`, `java`, `javascript`, `scala`, most of `python`), Apache-2.0 (`go`, from gosec; part of `python`, from bandit), GPL-2.0 (`c`), LGPL-3.0 (`rules/lgpl`) |

Left out on purpose: [opengrep-rules](https://github.com/opengrep/opengrep-rules) (LGPL-2.1 with the Commons Clause, which bars selling a service whose value comes from the rules, consulting included; frozen since January 2025), and sast-rules' `rules/gitlab` (GitLab EE licence) and `rules/lgpl-cc` (Commons Clause). One sast-rules rule is removed after the fetch, with a notice in the log: `csharp/crypto/rule-CertificateValidationDisabled.yml`, whose pattern Opengrep 2.1.0 cannot parse (any rule parse error makes it exit 2). Coverage differs from `p/default`: no Ruby, PHP, Rust or Terraform rules, so keep semgrep or add local rules for those.

Switching `engine` on a repository that imports into DefectDojo re-imports into the same test (`<sarif-category> <directory>`): the old engine's findings close and the new ones open, losing triage state. Give the Opengrep call its own `sarif-category` (for example `opengrep`) to keep a separate test.

Locally, the same engine and rules as a pre-commit hook, with Opengrep installed and sast-rules cloned at v2.10.2 next to the repository (the same directories as CI; delete the one rule above in the clone):

```yaml
repos:
  - repo: local
    hooks:
      - id: opengrep
        name: opengrep
        language: system
        entry: >-
          opengrep scan --error
          --config ../sast-rules/c --config ../sast-rules/csharp
          --config ../sast-rules/go --config ../sast-rules/java
          --config ../sast-rules/javascript --config ../sast-rules/python
          --config ../sast-rules/scala --config ../sast-rules/rules/lgpl
        types: [text]
```

**DefectDojo (#20).** `defectdojo: true` re-imports the semgrep JSON from default-branch runs as the DefectDojo test `<sarif-category> <directory>` (default `semgrep .`; give each call on one directory its own `sarif-category`). A scan that covered no file or reported errors (for example a per-file timeout) is not imported, because the re-import would close findings it did not see. DefectDojo deduplicates semgrep findings on rule, file, line and CWE, so moving code closes the old finding and opens a new one (scan type `Semgrep JSON Report`: ERROR is High, WARNING is Medium), also after a failed gate, never from pull requests. Pass the two secrets as for [Dependency Scan (App)](#dependency-scan--app-osv-scanner).

### SAST Scan (CodeQL)

The deep SAST tier. [CodeQL](https://codeql.github.com/) builds a database of the code and runs data-flow and taint queries that follow untrusted input across files and function calls, which pattern matching (`sast-precommit.yml`) cannot do. Alerts appear in the Security tab under Code scanning; the `codeql-gate` composite makes them a blocking check.

```yaml
# .github/workflows/sast.yml  (in each consuming repo)
name: SAST
on: [pull_request]
jobs:
  codeql:
    uses: sparkgeo/github-actions/.github/workflows/sast-scan.yml@<SHA>
    permissions:
      contents: read
      actions: read
      security-events: write   # Code Scanning upload
    with:
      actions-ref: <SHA>
      # languages: python,javascript-typescript   # empty auto-detects
      queries: security-extended
      fail-on-severity: high
```

**Languages.** One analysis job per language. Empty `languages` maps the repository's GitHub language list onto CodeQL identifiers and adds `actions` whenever `.github/workflows` has files, so workflow injection queries always run. Supported: `actions`, `cpp`, `csharp`, `go`, `java-kotlin`, `javascript-typescript`, `python`, `ruby`, `rust`. `swift` needs a macOS runner and is rejected; auto-detect skips it. A repository with no supported language fails the detect job: set `languages`, or do not call the workflow. Interpreted languages always use `build-mode: none` and `go` always uses `autobuild`. For `cpp`, `csharp`, `java-kotlin` and `rust`, `build-mode` is `none` (default, no build step) or `autobuild`; `manual` is not supported, because a reusable workflow cannot run the caller's build steps.

**Query suites.** `security-extended` (default; OWASP Top 10 plus extended CWE coverage), `security-and-quality` (adds maintainability queries, which the gate reports but never blocks on), `default` (core, fastest).

**Severity.** CodeQL attaches a CVSS-like `security-severity` to every security query. The gate maps it per the gate policy: `critical` ≥ 9.0, `high` ≥ 7.0 (default threshold), `medium` ≥ 4.0 (alias `moderate`), `low` ≥ 0.1, `none` reports only. Quality findings have no score and never block. The gate fails closed: it fails when detect or any analyze job fails, when no SARIF arrives, when a file is not SARIF, or when a score is not a number. Outputs: `max-severity` and `critical-count`, `high-count`, `medium-count`, `low-count`, `info-count`.

**Accepted risk.** The gate reads the SARIF from this run, not Code Scanning, so dismissing an alert in the Security tab does not stop it blocking. Exclude an accepted finding in a CodeQL config file passed as `config-file`: `query-filters` (exclude a query id) or `paths-ignore`, with the reason in a comment. The config file is read from the pull request's checkout, so put it under CODEOWNERS: a PR that edits it can switch queries off. Dismiss the alert in the Security tab as well, so the record is audited.

**Private repositories.** CodeQL's licence allows automated analysis (CI) only on open-source codebases (an OSI-approved licence); a private, non-open-source repository needs GitHub Code Security (GitHub Advanced Security), which also covers the Code Scanning upload. Without it, use `sast-precommit.yml` for SAST; #314 tracks Opengrep as the open-source option.

**DefectDojo (#20).** `defectdojo: true` re-imports each language's SARIF from default-branch runs as its own DefectDojo test, `codeql <language>` (scan type `SARIF`), so one language's import never closes another's findings. A separate job imports one language at a time, because parallel first imports would race to create the DefectDojo product and engagement; a language whose analysis failed imports nothing. Call `sast-scan.yml` once per repository: two calls would share the `codeql <language>` tests and close each other's findings. Same secrets as the other gates (see [Dependency Scan (App)](#dependency-scan--app-osv-scanner)).

### LLM Diff Review

`sast-llm-review.yml` (#181) has Claude read a pull request's changed files and comment on security defects that pattern matching misses: a missing authorization check, a deserialization path reachable from a request body. It never gates: semgrep, CodeQL and the tests do. **Do not make this a required check.** It is the worked example of the [security-agent rule](docs/ai-security-agent-rule.md); the PR that added it ticks each row.

```yaml
# .github/workflows/ci.yml
on: pull_request
concurrency:   # one review per PR at a time; a new push cancels the old one
  group: llm-review-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  llm-review:
    permissions:
      contents: read
      pull-requests: write   # the posting job only; the model job has read access
    uses: sparkgeo/github-actions/.github/workflows/sast-llm-review.yml@<SHA>
    with:
      actions-ref: <SHA>
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}   # Anthropic API key
```

- **What it reads.** The changed files' diff only, never the PR title, body or comments, and the review rules in `.github/llm-review.md` (first 20000 characters) at the base commit, so a PR cannot change the rules it is reviewed by; a new base branch takes effect on the next push. Copy [this repository's file](.github/llm-review.md) and edit its project section. Files without a text diff, or past `max-diff-chars`, are listed in the job summary as skipped.
- **Who it runs for.** Pull requests from branches of the same repository. Fork PRs and other events skip with a summary line; `pull_request_target` is refused. Dependabot PRs get no key and skip with a warning.
- **Own key.** Create an `llm-review` environment in the calling repository with its own `LLM_API_KEY` and a spend limit on the Anthropic side; the environment's secret wins over the one the caller passes. Add no required reviewer to it (every PR run would wait).
- **What it posts.** One `COMMENT` review per run, with each finding on its changed line. A finding without a traced path from input to sink says "informational". The posting job holds `pull-requests: write` and no key; it escapes the model's text (no mentions, images, HTML or link syntax) and takes severity and category from fixed lists. A finding already posted on the PR by this workflow (same file and category) is not repeated after a new push; a second, different finding of the same category in the same file is not posted while the first comment exists.
- **Precision.** React 👍 on a finding you confirm and 👎 on one you dismiss. Count them each quarter; recalibrate the rules or drop the reviewer after two quarters below 70 percent.
- **Cost.** One model call per run on `claude-haiku-5-5`; `max-diff-chars` caps the input. A refusal or a cut-off reply posts nothing and warns.
- **Data.** The diff goes to Anthropic. In a private repository, confirm the data processing agreement first (the `DPA on file` column in `docs/ai-agents.md`). In a public repository the review comments are public, like the diff.

The `anthropics/claude-code-security-review` action and `qodo-ai/pr-agent` are not on the org allowlist, so the workflow calls the API from a short Python script instead. pr-agent through a model gateway waits for that gateway (Step 26). CodeRabbit is the commercial equivalent.

### SAST deployment-branch gate (#20)

A branch such as `main`, `staging` or `prod` is promotable when the SAST gates and the coverage threshold pass on the merge commit. There is no separate quality-gate server: SonarQube was dropped because SonarQube Cloud is paid and the free Community Build analyses only the main branch. Findings go to DefectDojo (#185), which keeps the history, trends and SLA deadlines across repositories.

```yaml
# .github/workflows/deploy-gate.yml  (in each consuming repo)
name: Deployment gate
on:
  push:
    branches: [main, staging, prod]
jobs:
  semgrep:
    uses: sparkgeo/github-actions/.github/workflows/sast-precommit.yml@<SHA>
    permissions:
      contents: read
      actions: read            # SARIF upload on private repositories
      security-events: write
    with:
      actions-ref: <SHA>
      fail-on-severity: high
      defectdojo: true   # imports from the default branch only; staging/prod gate without importing
    secrets:
      DEFECTDOJO_URL: ${{ secrets.DEFECTDOJO_URL }}
      DEFECTDOJO_TOKEN: ${{ secrets.DEFECTDOJO_TOKEN }}
  codeql:   # open-source repositories, or private ones with GitHub Code Security
    uses: sparkgeo/github-actions/.github/workflows/sast-scan.yml@<SHA>
    permissions:
      contents: read
      actions: read
      security-events: write
    with:
      actions-ref: <SHA>
      fail-on-severity: high
      defectdojo: true
    secrets:
      DEFECTDOJO_URL: ${{ secrets.DEFECTDOJO_URL }}
      DEFECTDOJO_TOKEN: ${{ secrets.DEFECTDOJO_TOKEN }}
  tests:
    uses: sparkgeo/github-actions/.github/workflows/test-python.yml@<SHA>   # or test-node.yml, test-go.yml
    permissions:
      contents: read
    with:
      actions-ref: <SHA>
      coverage-threshold: 80
```

Make the gate jobs required checks on the deployment branches. DefectDojo imports run only from the default branch: `staging` and `prod` still gate, but code that exists only on those branches is not imported until it reaches the default branch. Not covered: SonarQube's maintainability metrics (code smells, duplication).

### SAST scheduled rescan (#21)

The pull request scans and the deployment gate run only when code changes. A weekly run on the default branch picks up new semgrep rules and CodeQL queries without a new commit, and re-imports the results into DefectDojo. Both workflows already import on `schedule`, so the rescan is a schedule on the deployment gate workflow above, not a second workflow: the same inputs mean the same DefectDojo tests (`<sarif-category> <directory>`, `codeql <language>`), and `sast-scan.yml` stays one call per repository. Change the gate example's trigger, threshold and concurrency:

```yaml
on:
  push:
    branches: [main, staging, prod]
  schedule:
    - cron: '0 2 * * 1'   # Mondays 02:00 UTC, default branch
  workflow_dispatch:
# One run per branch at a time, queued rather than cancelled: a rescan and a
# push gate on main import into the same DefectDojo tests.
concurrency:
  group: deploy-gate-${{ github.ref }}
  cancel-in-progress: false
jobs:
  semgrep:
    # ... as above, with:
    with:
      actions-ref: <SHA>
      # Report only on the schedule: nobody waits on it.
      fail-on-severity: ${{ github.event_name == 'schedule' && 'none' || 'high' }}
      defectdojo: true
  codeql:
    # ... same fail-on-severity expression
```

With `fail-on-severity: none` a scheduled run fails only when a scan step itself breaks. A semgrep scan that covered no file or reported errors passes but is not imported, and says so in a warning: read the run's warnings. A finding that a rule update adds appears in DefectDojo as new on the next re-import; a rule that stops matching closes its findings. In a public repository GitHub disables `schedule` triggers after 60 days without repository activity, which is the case this rescan is for: `gh workflow enable deploy-gate.yml` turns it back on. The trend views and SLA set-up are in [docs/gate-policy.md](docs/gate-policy.md#defectdojo-hand-off).

### Tagging standard

Every cloud resource and Kubernetes workload carries five tags or labels: `owner`, `project`, `environment`, `data-class` and `exposure` (SecOps plan Step 31, issue #114). The standard lives in [`policies/tags/standard.yml`](policies/tags/standard.yml) and is explained in [`docs/tagging-standard.md`](docs/tagging-standard.md); `tags.rego` reads that file; the other enforcement points mirror it, and `tests/tagging/run.sh` fails when a mirror's tag keys drift from it.

| Stack | Enforcement | Switch |
|---|---|---|
| Terraform / OpenTofu on AWS or Azure | `tflint` composite second pass with [`policies/tags/tflint/`](policies/tags/tflint) (`aws_resource_missing_tags`, `azurerm_resource_missing_tags`), run on root modules only so child modules inherit the root's AWS provider `default_tags`; checks key presence, not values; a missing tag counts as `high`, so `fail-on-severity: critical` or `none` reports without failing | `require-tags` (default `true`), `tags-provider` (default `aws`; `azurerm` for Azure, one provider per call) on the composite and `lint-iac.yml` |
| Terraform / OpenTofu providers | checkov custom policies [`policies/tags/checkov/`](policies/tags/checkov): `SPK_TAG_1` AWS `default_tags`, `SPK_TAG_2` Google `default_labels` must declare the five keys | Run directly with `checkov --external-checks-dir policies/tags/checkov`; no reusable workflow loads these policies yet |
| Helm / Kustomize | `tags.rego` in the k8s-policy bundle: required labels with enum and pattern checks on every workload kind and `Namespace` | `require-tags` (default `true`) on the composite and `k8s-policy.yml` |
| AWS CDK | [`docs/examples/cdk/required_tags_aspect.py`](docs/examples/cdk/required_tags_aspect.py) and [`required-tags-aspect.ts`](docs/examples/cdk/required-tags-aspect.ts): an aspect that fails synth on a missing key or a value outside the enum | `RequiredTagsAspect.apply(stack)` in the app; the DR check for CDK apps is the separate [`dr-check-cdk.yml`](#dr-check-cdk-cdk-nag) |

Kubernetes label values cannot contain `@`, so an email owner is written `bob_at_sparkgeo.com` in labels (`label_pattern` in the standard). GCP has no tflint label rule; the checkov policy covers `google` providers. Values that are variables or tokens are not validated at lint time.

```bash
# Terraform, tagging pass only (run in each root module)
tflint --init --config policies/tags/tflint/aws.tflint.hcl
tflint --config policies/tags/tflint/aws.tflint.hcl --only aws_resource_missing_tags --minimum-failure-severity=notice
# Provider default tags
checkov -d . --framework terraform --external-checks-dir policies/tags/checkov -c SPK_TAG_1,SPK_TAG_2
# Rendered manifests
helm template release charts/my-chart | conftest test --all-namespaces -p .github/actions/k8s-policy/policies -d policies/tags/standard.yml -
```

### DR Check (checkov policy pack)

[`dr-check-tofu.yml`](.github/workflows/dr-check-tofu.yml) asks one question of every Terraform or OpenTofu change: will this survive a region loss (issue #93, plan Steps 8 and 19). It runs the `checkov` composite twice. The advisory run covers every id in [`policies/dr/checks.txt`](policies/dr/checks.txt) (S3 versioning and replication, RDS backups and Multi-AZ, DynamoDB PITR, ElastiCache snapshots, encrypted Backup vaults, and the GCP and Azure equivalents) plus the graph policies in [`policies/dr/`](policies/dr): `SPK_DR_1` RDS in an `aws_backup_selection`, `SPK_DR_2` EFS in one, `SPK_DR_3` DynamoDB in one or with PITR, `SPK_DR_4` backup plans whose every rule has `lifecycle.delete_after` and a `copy_action` (checkov cannot read the destination vault's region, so review that by hand). Its findings become one PR comment per scanned directory (marker `<!-- dr-check: <directory> -->`) grouped by resource with the check name, a remediation snippet and the guideline link checkov returns (the `SPK_DR_*` policies link to this section; with the composite's `--skip-download`, built-in checks may have none), followed by every `checkov:skip` that carries no reason. The strict run then fails the job on the `strict-checks` ids only. With `strict-checks` empty (the default) nothing blocks: the workflow only comments.

```yaml
# .github/workflows/dr-check.yml in the consuming repo
on:
  pull_request:
jobs:
  dr:
    permissions:
      contents: read
      pull-requests: write
    uses: sparkgeo/github-actions/.github/workflows/dr-check-tofu.yml@<SHA>
    with:
      actions-ref: <SHA>
      strict-checks: CKV_AWS_133,CKV_AWS_28   # default empty: advisory only; ids must come from policies/dr
      # runs-on: ubuntu-latest   # without the Blacksmith GitHub App
```

Pin `actions-ref` to the same SHA as the workflow: the composite, the report script and `policies/dr` all load from it, and a branch such as `main` moves under you. `pull-requests: write` is only for the comment; without it (or with `comment: false`) the comment step warns and the job carries on, and the report is still in the job summary and the `artifact-name` artefact (default `dr-check`, kept 14 days; give each call in one run its own name). The artefact's checkov JSON has its `code_block` fields removed, because with `plan-json` they would hold plan lines, which can include secrets. Add a per-PR `concurrency` group with `cancel-in-progress: true` to the calling workflow so two quick pushes do not race on the comment.

`plan-json` scans one plan file (`tofu show -json plan.out > plan.json`) with the `terraform_plan` framework instead of the directory, so `count` and `for_each` are resolved. The path is read from this repository's checkout: the called job cannot see files made in the calling job, so the plan must be committed, and a plan can hold secrets. Use the directory scan unless the plan is safe to commit. Suppress a finding with `# checkov:skip=CKV_AWS_144:<tier or exception issue>` inside the resource; a skip without text is reported. `SPK_DR_1` and `SPK_DR_2` look for a direct reference from an `aws_backup_selection`; a selection by tag does not count, so skip the check with that reason. The tiers, the full id-to-control table, the `strict-checks` list per tier and the manual controls are in [`docs/dr-checklist.md`](docs/dr-checklist.md); [`docs/examples/dr/`](docs/examples/dr) holds a compliant stack.

## Dependency scanning

PR gates that check dependencies for known vulnerabilities. Automated update PRs are handled separately by the central Renovate runner (see issue #8), not these workflows.

### Dependency Scan — App (osv-scanner)

Scans every lockfile in the repo (Python, JS/TS, Go, Ruby, Rust, Java, …) against the [OSV database](https://osv.dev). Language-agnostic — no per-ecosystem config. Findings are emitted as job-level annotations and uploaded as SARIF; the job fails when any vulnerability's CVSS score is at or above `fail-on-severity`.

**Malicious packages.** osv.dev carries the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) feed as `MAL-*` advisories (plan Step 3 Standard). They have no CVSS score, so a severity threshold alone would never block them; with `fail-on-malicious: true` (default) any `MAL-*` advisory fails the job and is annotated as an error naming the package. Packages nobody has reported yet are the job of the GuardDog gate (#229); maintenance and reputation, of `dependency-reputation.yml` (#111).

```yaml
# .github/workflows/dep-scan.yml
name: Dependency Scan
on: [pull_request]
jobs:
  app:
    uses: sparkgeo/github-actions/.github/workflows/dep-scan-app.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # required for SARIF upload
    with:
      actions-ref: <SHA>
      fail-on-severity: critical   # default; 'high' for a stricter gate
      # runs-on: ubuntu-latest   # without the Blacksmith GitHub App
```

`fail-on-severity` maps to CVSS: `critical` ≥ 9.0, `high` ≥ 7.0, `medium` ≥ 4.0, `low` ≥ 0.1, `none` never fails. Same vocabulary on every scanner in this repo: [docs/gate-policy.md](docs/gate-policy.md). An advisory group with no CVSS score is scored from a severity label on any of its advisories (GitHub advisories carry one), at the threshold the label names: `CRITICAL` 9.0, `HIGH` 7.0, `MODERATE` 4.0, `LOW` 0.1. A group with neither (for example a `GO-*` advisory with no GitHub alias) cannot be gated by severity: its warning says to review it by hand. On a private repo with no GitHub Code Security license, set `sarif-upload: false` (findings still appear as job annotations and in the log).

**EPSS/KEV override (Advanced tier, #80).** With `epss-override: true` the job reads the latest [threat-feeds](#threat-feeds-mirror-and-composite) snapshot and, before the gate, raises any finding whose CVE has EPSS ≥ `epss-threshold` (default `0.10`), is on CISA KEV, or has NIST LEV ≥ 0.5 to critical; `downgrade: true` also drops a high or critical finding one row when EPSS < 0.01, it is not on KEV and LEV < 0.1; a CVE missing from the EPSS feed is never lowered. A history release whose `epss.json` does not match its `SHA256SUMS` fails the job. The job summary lists every finding that moved and why; the SARIF in the Security tab keeps the tool's own scores. Each moved finding records the dated snapshot tag (also when `feeds-ref` is `latest`); pass it as `feeds-ref: <YYYY-MM-DD>` to re-run the gate against that day's scores. The override needs `actions-ref` at this version or later, because it reads the osv-scanner composite's `json` output. Rules: [docs/gate-policy.md](docs/gate-policy.md#likelihood-override-epss-kev-lev).

```yaml
    with:
      actions-ref: <SHA>
      epss-override: true
      downgrade: true   # optional
```

**DefectDojo (Standard tier, #185).** `defectdojo: true` re-imports the findings the gate read into DefectDojo, the cross-repository queue where SLA deadlines run; `secrets-scan.yml` takes the same input. Pass the two secrets explicitly (or `secrets: inherit`): without them the import is skipped with a summary line. Only default-branch runs (push, schedule, dispatch) import, so call the workflow from a push or schedule trigger too, not only `pull_request`. Setup, token role, tags and SLA: [docs/gate-policy.md](docs/gate-policy.md#defectdojo-hand-off).

```yaml
    with:
      actions-ref: <SHA>
      defectdojo: true
      defectdojo-environment: production   # production, staging, development or test
    secrets:
      DEFECTDOJO_URL: ${{ secrets.DEFECTDOJO_URL }}
      DEFECTDOJO_TOKEN: ${{ secrets.DEFECTDOJO_TOKEN }}
```

### SBOM Generate (syft)

The build-stage inventory. [syft](https://github.com/anchore/syft) scans a source directory (lockfiles, vendored packages) or a container image reference and writes one SBOM per format: `sbom/sbom.cyclonedx.json` and `sbom/sbom.spdx.json`. The workflow uploads the directory as a workflow artefact (`sbom` by default) on every run and, on a `release` event, attaches the files to that release as assets. [SBOM Scan](#sbom-scan-grype) scans this artefact, so the inventory that is published is the one that was scanned.

```yaml
# .github/workflows/release.yml
on:
  release:
    types: [published]

jobs:
  sbom:
    uses: sparkgeo/github-actions/.github/workflows/sbom-generate.yml@<SHA>
    permissions:
      contents: write   # attach the SBOM to the release
    with:
      actions-ref: <SHA>
      target: .                                 # or a public image reference
      formats: cyclonedx-json,spdx-json         # default
      attach-to-release: true                   # default; only acts on release events
```

On `pull_request` (or any non-release trigger) call it from a separate job with `contents: read`: the artefact is still uploaded and nothing is attached. Each call in one release needs its own `artifact-name`, because the release assets are named `<artifact-name>.cyclonedx.json` and `<artifact-name>.spdx.json`.

For an image target the runner pulls from the registry directly. `sbom-generate.yml` runs in its own job, so a login in your workflow does not reach it: it scans directories and public images only. For a private image, run the `syft` composite in your own job after `docker login` (or set `SYFT_REGISTRY_AUTH_*` in that job). Scanning a directory needs no credentials. Package counts per file are written to the job summary.

The attach job runs on `release` events only. A release created with `GITHUB_TOKEN` (release-please, semantic-release, `gh release create` in a workflow) does not start `release` workflows, so nothing is attached; the artefact is still uploaded on whatever trigger called the workflow.

### SBOM Scan (grype)

The PR/CI counterpart to SBOM Generate. [grype](https://github.com/anchore/grype) matches the SBOM artefact against its vulnerability database, so the inventory that is published is the one that was checked. The JSON results go to the shared [severity gate](docs/gate-policy.md) (format `grype-json`): one annotation per affected package, an `error` at or above `fail-on-severity` (which fails the job), else a `warning`. Every match goes to the Security tab as SARIF (category `grype`).

```yaml
# .github/workflows/release.yml (add to the same file as the sbom job)
  sbom-scan:
    needs: [sbom, vex]   # vex only when vex-artifact is set: the artefact must exist first
    uses: sparkgeo/github-actions/.github/workflows/sbom-scan.yml@<SHA>
    permissions:
      contents: read
      security-events: write   # SARIF upload; drop when sarif-upload is false
    with:
      actions-ref: <SHA>
      sbom-artifact: sbom              # default; must match sbom-generate's artifact-name
      sbom-file: sbom.cyclonedx.json   # default
      fail-on-severity: critical       # default
      only-fixed: false                # true ignores matches with no fix yet
      sarif-category: grype            # default; unique per call in one repo
      runs-on: blacksmith-2vcpu-ubuntu-2404   # default; x64 or arm64
      vex-artifact: vex                # optional; from vex.yml (issue #232)
```

`fail-on-severity` takes `critical`, `high`, `medium`, `low` or `none`, as in every gate here ([gate policy](docs/gate-policy.md)): `critical` enforces the 48 h SLA row in CI, `high` adds the 7 d row, and so on. A match scores the highest CVSS base score on it or on its related vulnerabilities (a GHSA often carries its CVE's score there). With no CVSS score, grype's severity label stands in (Critical 9.0, High 7.0, Medium 4.0, Low 0.1), and a `Negligible` or `Unknown` label scores 0: reported for review by hand, never blocking.

To ignore a false positive, add a rule to `.grype.yaml` at the repo root; `sbom-scan.yml` checks out only that file, and grype reads it. The file can switch matches off, so review changes to it like code (a CODEOWNERS entry helps). Each `sbom-scan.yml` call in one repo needs its own `sarif-category`, or later uploads replace earlier ones.

### VEX (OpenVEX statements beside the SBOM)

An SBOM tells a client what is inside. Without VEX, their scanner reports every CVE in it, including the ones already triaged as not reachable or mitigated. A VEX statement records that decision once, in a machine-readable form, and travels with the SBOM (SecOps plan Step 2 Standard).

**Writing a statement.** Write one file per decision under `vex/` with [vexctl](https://github.com/openvex/vexctl):

```sh
vexctl create \
  --product pkg:pypi/certifi@2022.12.7 \
  --vuln CVE-2023-37920 --aliases GHSA-xqr8-7jwr-rhp7 \
  --status not_affected --justification inline_mitigations_already_exist \
  --impact-statement "We ship our own CA bundle and never load certifi's." \
  --author "@alice" --file vex/CVE-2023-37920.json
```

- `--product` is the package URL exactly as the SBOM lists it. grype applies a statement to an SBOM scan only on that match. A statement naming the application with the package as a subcomponent is ignored.
- `--vuln` is the CVE, and `--aliases` holds the ID grype reports (`GHSA-...` for language packages). Without the alias, grype does not apply the statement.
- Statuses: `not_affected` needs a `--justification` (`component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`). `affected` needs an `--action-statement`. `fixed` needs `--status-notes` naming the patched build or backport commit. `under_investigation` needs nothing extra. `--product` must carry the exact version: a package URL without one could cover every version.

**Review.** The PR that adds the file is the review record: a security reviewer approves it. This repository cannot enforce that for you: add `/vex/ @sparkgeo/security-team` to the consuming repo's CODEOWNERS and turn on "Require review from Code Owners" in its branch ruleset. Without both, any approver can merge a dependency bump together with the statement that hides its CVE from the gate, and the finding it closes links to the PR (#61, #185). The `vex` job fails on a statement with a missing status, product, justification or action statement. It warns when a statement names a package that is not in the SBOM. The `sbom-scan` job warns when a statement matches no finding grype reports (stale), or when grype did not apply a `not_affected` or `fixed` statement and still counts the match, so both get fixed or removed.

**Reaching the client.** `vex.yml` runs after `sbom-generate.yml` and publishes `vex.openvex.json` (for grype, Trivy and other OpenVEX readers) and `vex.cyclonedx.json` (for Dependency-Track) as release assets beside the SBOM. A client's scanner given both stops flagging what the statements cover. In this repository's own gate, `sbom-scan.yml` with `vex-artifact` lists covered matches as notices ("not_affected per VEX" or "fixed per VEX"); they stay out of the blocking count.

```yaml
# .github/workflows/release.yml (same file as the sbom and sbom-scan jobs)
  vex:
    needs: sbom
    uses: sparkgeo/github-actions/.github/workflows/vex.yml@<SHA>
    permissions:
      contents: write   # release assets; contents: read when attach-to-release is false
    with:
      actions-ref: <SHA>
      statements-dir: vex   # default
```

**Signed attestation (Advanced, release only).** `vexctl attest` only attests images that appear as products in the statements, which conflicts with the package-URL products grype needs. Instead, attach the merged document to the released image in the release job with the cosign composite (#15): `cosign attest --yes --type openvex --predicate vex.openvex.json <image>@<digest>`. Keyless signing needs the job's `id-token: write` OIDC token and push access to the registry, so this step runs only in a real release; CI does not exercise it.

`tests/vex` holds an SBOM with certifi 2022.12.7 and a `not_affected` statement for CVE-2023-37920 (GHSA-xqr8-7jwr-rhp7). `tests/vex/run.sh` checks the statement checks, the stale checks and the CycloneDX copy. It also checks the shared gate and `vex-report.sh` against grype results recorded with and without the statement: at `fail-on-severity: critical` the gate blocks without the VEX and passes with it. The `vex` CI job runs the composite and live grype with the merged VEX at `fail-on-severity: none`, and asserts 1 suppressed match and 0 stale statements. It does not gate on a threshold, because new advisories for the fixture package would break it.

### Build Provenance (SLSA)

The release-integrity step. [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) produce signed [SLSA](https://slsa.dev/spec/v1.0/levels) provenance: a statement that *this* file or image digest was attested by *this* workflow, run from *this* commit and ref of the calling repository. It is SLSA Build L2, not L3: the subject is built in the caller's own job before it reaches this workflow, and the default runner is Blacksmith, a self-hosted runner to GitHub. L3 needs the build itself inside an isolated reusable workflow on GitHub-hosted runners. Signing is keyless through Sigstore with the workflow's OIDC token, and the attestation is stored against the calling repository, so there are no keys to manage. With `sbom-artifact` set, the SBOM from `sbom-generate.yml` is attached to the same subject as an SBOM attestation. For images, cosign signing (`container-sign.yml`, #15, PR #159, not merged yet) will sign the digest; provenance records how the digest was produced. Use both once it lands.

Files reach the workflow as a workflow artefact; image digests need no download. The workflow sets no permissions of its own and inherits the calling job's grant, so always give the caller job an explicit `permissions` block like the ones below.

```yaml
# .github/workflows/release.yml
on:
  release:
    types: [published]

jobs:
  build:
    # ... build release files, upload them as the `dist` artefact ...

  sbom:
    uses: sparkgeo/github-actions/.github/workflows/sbom-generate.yml@<SHA>
    permissions:
      contents: write                 # attach the SBOM to the release
    with:
      actions-ref: <SHA>

  provenance:
    needs: [build, sbom]
    uses: sparkgeo/github-actions/.github/workflows/build-provenance.yml@<SHA>
    permissions:
      contents: read
      id-token: write
      attestations: write
    with:
      subject-artifact: dist
      subject-path: subjects/*        # the artefact is downloaded into subjects/
      sbom-artifact: sbom
      sbom-file: sbom.cyclonedx.json   # default

  provenance-image:
    needs: build-and-push
    uses: sparkgeo/github-actions/.github/workflows/build-provenance.yml@<SHA>
    permissions:
      contents: read
      id-token: write
      attestations: write
      packages: write                 # push the attestation next to the image on GHCR
    with:
      subject-digest: ${{ needs.build-and-push.outputs.digest }}
      subject-name: ghcr.io/sparkgeo/app
```

**Verify before deploy.** Attestations made through this reusable workflow are signed by it, so name it as the signer; `--repo` checks the source repository recorded in the certificate, and `--source-ref` the ref the caller ran on. Without `--source-ref`, an attestation made on any branch, a PR branch included, passes. Pin it to the release tag (or `refs/heads/main` for main-branch deploys). This workflow builds nothing and attests whatever its caller passes, so `--signer-workflow` alone does not say which of your workflows produced the file: also check the certificate's `buildConfigURI`, which names the calling workflow and ref. Attestations made on Blacksmith runners record `runnerEnvironment: self-hosted`, so do not add `--deny-self-hosted-runners` unless the caller passes `runs-on: ubuntu-latest`.

```bash
# Release file
gh attestation verify dist/app-1.4.2.tar.gz --repo sparkgeo/app --source-ref refs/tags/v1.4.2 \
  --signer-workflow sparkgeo/github-actions/.github/workflows/build-provenance.yml \
  --format json --jq '.[].verificationResult.signature.certificate.buildConfigURI' \
  | grep -qx 'https://github.com/sparkgeo/app/.github/workflows/release.yml@refs/tags/v1.4.2'
# Its SBOM attestation
gh attestation verify dist/app-1.4.2.tar.gz --repo sparkgeo/app --source-ref refs/tags/v1.4.2 \
  --signer-workflow sparkgeo/github-actions/.github/workflows/build-provenance.yml \
  --predicate-type https://cyclonedx.org/bom
# Container image (bundle read from the registry; needs docker login for private images)
gh attestation verify oci://ghcr.io/sparkgeo/app@sha256:... --repo sparkgeo/app --source-ref refs/tags/v1.4.2 \
  --signer-workflow sparkgeo/github-actions/.github/workflows/build-provenance.yml --bundle-from-oci
```

`gh attestation verify` fails when no attestation matches, so it is a gate on its own: put it in the deploy job before the rollout step. For another registry with long-lived credentials (Docker Hub with an access token) pass `registry-username` and `registry-password` as workflow secrets, and name their registry in the `registry-host` input (for example `docker.io`): the run fails unless `subject-name` is on that host, so the credentials never reach another registry. `subject-name` must be one line of `registry.host[:port]/path` in lowercase, with no tag or digest. ECR tokens expire after 12 hours and cannot pass between jobs, so ECR is not supported until the workflow takes cloud credentials.

### Test (Python)

The PR-stage test gate for Python repositories: `pytest` under `coverage.py`, blocking on any failed or errored test, on pytest stopping early (collection error, bad arguments, no tests collected), and on line coverage below `coverage-threshold`. It defines the per-runtime test contract (`working-directory`, `runtime-version`, `coverage-threshold`, `extra-args`, and the outputs below) that the Node (#72) and Go (#73) workflows share.

```yaml
# .github/workflows/test.yml
name: Test
on: [pull_request]
permissions:
  contents: read
jobs:
  python:
    uses: sparkgeo/github-actions/.github/workflows/test-python.yml@<SHA>
    with:
      actions-ref: <SHA>          # pin to the SAME SHA so the composite is immutable too
      coverage-threshold: 80      # default
      # working-directory: services/api
      # runtime-version: '3.12'   # default: .python-version, then requires-python, then 3.12
      # extra-args: '-m "not slow" --maxfail=5'   # split like a shell line; quotes group words
      # coverage-source: src/mypkg  # default: the project's [tool.coverage.run] config
      # artifact-name: pytest-results   # give each call in one run its own name
      # runs-on: ubuntu-latest      # default: blacksmith-2vcpu-ubuntu-2404
```

**Install detection.** `uv.lock` → `uv sync --frozen` (uv from a checksum-verified release tarball); `poetry.lock` → `poetry install`; otherwise every `requirements*.txt` into a fresh venv, plus `pip install -e .` when there is a `setup.py` or a `pyproject.toml` with a `[project]` or `[build-system]` table. `pytest` and `coverage` are added when the project does not declare them. Anything else: set `install-command` (runs inside a fresh venv already on `PATH`). Download caches are keyed on the exact lockfile hash. poetry and the fallback `pytest`/`coverage` come from PyPI by version, without hashes; use `uv.lock` or `install-command` where every install must be hash-checked. Dependabot does not bump the `uv-version`/`uv-sha256*`/`poetry-version` defaults: they are updated by hand (see [docs/approved-actions.md](docs/approved-actions.md)).

**Outputs.** Failed tests appear as inline PR annotations (`junit_family=xunit1` keeps file and line). The step summary shows total/failed/skipped and the coverage percentage; `junit.xml` and `coverage.xml` are uploaded as the `artifact-name` artifact (default `pytest-results`) for 14 days. Coverage measurement follows the project's `[tool.coverage.run]` config; set `coverage-source` to override. When pytest-cov is installed the gate passes `--no-cov`, so `--cov` in `addopts` does not take the measurement away from `coverage run`. The workflow outputs `tests-total`, `tests-failed`, `tests-skipped` and `coverage-percent` (one decimal, rounded down) for later jobs.

**Codecov (optional).** Not built in: `codecov/codecov-action` is not on the org allowlist, and GitHub resolves every `uses:` in a composite before `if:` runs, so even a disabled step would fail. Upload from a follow-on job in the caller using the artifact once `codecov/*` is allowlisted:

```yaml
  codecov:
    needs: python
    runs-on: ubuntu-latest
    permissions: { contents: read, id-token: write }
    steps:
      - uses: actions/download-artifact@<SHA>
        with: { name: pytest-results }
      - uses: codecov/codecov-action@<SHA>
        with: { files: coverage.xml, use_oidc: true }
```

### Test (Node)

The PR-stage test gate for Node.js repositories: `vitest` or `jest` (auto-detected from `package.json`) under coverage, blocking on any failed or errored test, on no test running, on the runner exiting non-zero without a failed test (startup error, bad arguments), and on line coverage below `coverage-threshold`. Same contract as [Test (Python)](#test-python): the shared inputs and the four outputs match, so a caller swaps the workflow path; `install-command` and `test-command` are runtime-specific.

```yaml
# .github/workflows/test.yml
name: Test
on: [pull_request]
permissions:
  contents: read
jobs:
  node:
    uses: sparkgeo/github-actions/.github/workflows/test-node.yml@<SHA>
    with:
      actions-ref: <SHA>          # pin to the SAME SHA so the composite is immutable too
      coverage-threshold: 80      # default
      # working-directory: apps/web
      # runtime-version: '22'     # default: .nvmrc, then .node-version, then 22
      # extra-args: '--project unit'  # split like a shell line; quotes group words
      # artifact-name: node-test-results   # give each call in one run its own name
      # runs-on: ubuntu-latest      # default: blacksmith-2vcpu-ubuntu-2404
```

**Project requirements.** vitest needs `@vitest/coverage-v8` (or `-istanbul`) in `devDependencies`; jest needs `jest-junit`. The composite fails early with a message naming the missing package. Coverage scope follows the project's own vitest/jest config (`coverage.include`, `collectCoverageFrom`).

**Install detection.** `pnpm-lock.yaml` → `pnpm install --frozen-lockfile` (pnpm from `packageManager` in `package.json`, or the `pnpm-version` input); `yarn.lock` → `yarn install --frozen-lockfile` (v1) or `--immutable` (berry via corepack); `package-lock.json` / `npm-shrinkwrap.json` → `npm ci`. `setup-node` caches the package-manager store on the lockfile hash. Anything else: `install-command`, and `test-command` for a custom runner (it must write JUnit to `$JUNIT_XML` and cobertura XML to `$COVERAGE_XML`).

**Outputs.** Failed tests appear as inline PR annotations on the test file (line 1: neither runner reports line numbers in JUnit). The step summary shows total/failed/skipped and the coverage percentage; `junit.xml` and `coverage.xml` are uploaded as the `artifact-name` artifact (default `node-test-results`) for 14 days. The workflow outputs `tests-total`, `tests-failed`, `tests-skipped` and `coverage-percent` (one decimal, rounded down) for later jobs.

### Test (Go)

The PR-stage test gate for Go modules: `go test -race` with `-covermode=atomic -coverprofile`, blocking on any failed test, on `go test` exiting non-zero without a failed test, on no tests run, and on statement coverage below `coverage-threshold`. Same contract as [Test (Python)](#test-python) and [Test (Node)](#test-node); `packages` and `race` are Go-specific.

```yaml
# .github/workflows/test.yml
name: Test
on: [pull_request]
permissions:
  contents: read
jobs:
  go:
    uses: sparkgeo/github-actions/.github/workflows/test-go.yml@<SHA>
    with:
      actions-ref: <SHA>          # pin to the SAME SHA so the composite is immutable too
      coverage-threshold: 80      # default
      # working-directory: services/api
      # runtime-version: '1.24'   # default: the go directive in go.mod
      # packages: './internal/...'
      # extra-args: '-tags integration -run "TestA|TestB"'   # split like a shell command line
      # race: false               # e.g. CGO unavailable
      # artifact-name: go-test-results   # give each call in one run its own
      # runs-on: ubuntu-latest    # default is Blacksmith x64; use this without the Blacksmith app
```

**No third-party tooling.** `go test -json` is converted to JUnit by a stdlib Python script next to the composite; coverage is the exact statement percentage from the coverprofile (`go tool cover -func` rounds to one decimal, which would let 79.96% pass an 80% gate). `setup-go` caches the module and build caches on `go.sum` (`go.mod` when there is none). A build failure or a panic outside any test becomes a synthetic failing `(package)` case so it is never silently dropped; a parent test that failed only because a subtest did is not counted again.

**Outputs.** Failed tests appear as inline PR annotations at the first `file_test.go:N:` line of the test's output (job-level when there is none, e.g. a panic). The step summary shows total/failed/skipped and the coverage percentage; `junit.xml`, `gotest.json` and `coverage.out` are uploaded as the `artifact-name` artifact (default `go-test-results`) for 14 days. The workflow outputs `tests-total`, `tests-failed`, `tests-skipped` and `coverage-percent` (one decimal, rounded down) for later jobs.

### E2E (Playwright)

[`e2e-playwright.yml`](.github/workflows/e2e-playwright.yml) runs the repo's Playwright suite as a PR gate (issue #75). The repo keeps its own `playwright.config` and specs; the workflow supplies caching, sharding, reporting and artefacts.

```yaml
# .github/workflows/e2e.yml in the consuming repo
on:
  pull_request:
jobs:
  e2e:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/e2e-playwright.yml@<SHA>
    with:
      actions-ref: <SHA>
      working-directory: web
      shards: 2
      # target-url: https://preview.example.com   # empty runs the webServer from playwright.config
```

**Config contract.** `use.baseURL` reads `process.env.BASE_URL` (set from `target-url`) with the local server as the fallback, and `webServer` is left undefined when `BASE_URL` is set; `trace: 'retain-on-failure'` gives the traces the workflow uploads. [`tests/e2e-playwright/fixtures/project/playwright.config.js`](tests/e2e-playwright/fixtures/project/playwright.config.js) is a complete example. `@playwright/test` must be in `devDependencies`; browsers (`chromium` by default, `browsers: chromium firefox webkit` for all three) are installed with their OS libraries and cached per Playwright version.

**Inputs.** `working-directory` (default `.`), `target-url` (exported as `BASE_URL`; empty uses the `webServer`), `project`, `shards` (1-50, default 1), `browsers` (default `chromium`), `extra-args` (split like a shell command line), `runtime-version`, `install-command`, `pnpm-version`, `artifact-name` (default `playwright`; give each call in one run its own), `runs-on` (default Blacksmith x64), `actions-ref`. `actions-ref` is required (#282): set it to the same SHA as the workflow. Callers that run Playwright from a workspace root can point `working-directory` at the app; the binary is found in hoisted `node_modules/.bin` folders up to the repository root.

**Output.** The `github` reporter puts one check annotation per failure at the spec file and line; the step summary lists tests per file and every failure with its message. The workflow outputs `tests-total`, `tests-failed` and `tests-skipped`, summed over all shards by the report job. Artefacts (prefix `artifact-name`): `playwright-results[-N]` (JUnit and blob; also the HTML report when unsharded and the run wrote a blob) always, `playwright-traces[-N]` (`test-results/`: traces, videos, screenshots) only when tests fail, and with `shards > 1` a merged `playwright-report`. The report job builds that report with `npx @playwright/test@<installed version>` (install scripts off).

**Artefacts can hold secrets.** Traces and reports record typed values, request headers, cookies and screenshots, and are kept 14 days. In a public repo anyone can download them: use throwaway test accounts, and never let tests type a real credential. Egress: the npm registry and `cdn.playwright.dev` for browser downloads. Pair with the `axe-core` checks from #70 inside the same suite for accessibility.

### E2E (AI-assisted)

[`e2e-ai-playwright.yml`](.github/workflows/e2e-ai-playwright.yml) adds AI-assisted browser tests to the deterministic gate above (issue #182). The repo's Playwright specs use [Stagehand](https://github.com/browserbase/stagehand) (`act`, `extract`, `observe` on a Playwright page) with Claude, for steps that break on every DOM change. An optional `tenant-isolation` project signs in as a second user and opens objects the first user created. An exploratory sweep agent tries to break the main journey before a release. Read [docs/testing.md](docs/testing.md) before the first run: the spec contract, the sandbox, the test accounts and cost.

```yaml
# .github/workflows/e2e-ai.yml in the consuming repo
on:
  pull_request:
  release:
    types: [published]

jobs:
  e2e-ai:
    permissions:
      contents: read
      issues: write            # cross-tenant tracking issue; drop with open-issues: false
    uses: sparkgeo/github-actions/.github/workflows/e2e-ai-playwright.yml@<SHA>
    with:
      actions-ref: <SHA>
      target-url: https://app.staging.example.com
      blocked-hosts: app.example.com
      tenant-isolation: true
      sweep: ${{ github.event_name == 'release' }}
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}       # or on the e2e-ai environment
      E2E_TEST_USER: ${{ secrets.E2E_TEST_USER }}
      E2E_TEST_PASSWORD: ${{ secrets.E2E_TEST_PASSWORD }}
      E2E_TEST_USER_2: ${{ secrets.E2E_TEST_USER_2 }}
      E2E_TEST_PASSWORD_2: ${{ secrets.E2E_TEST_PASSWORD_2 }}
```

**Never a gate.** A model reads the page, so a result is advice: do not make this a required check (security-agent rule 5). A test that passes only on its retry is reported as an unstable AI step; one that fails twice, as a step to replace with a deterministic one. The job stays green either way.

**Sandbox.** The tests and the sweep run as a separate Linux user without sudo, with only the variables the workflow passes. iptables rules on that user's uid let it reach the target's addresses, the model endpoint, the hosts in `allowed-hosts` (your staging API, SSO or asset hosts), 127.0.0.0/8 and DNS, and nothing else, including the runner's other addresses and the cloud metadata service. IPv4 only. Install, browser download and artefact upload happen outside the sandbox, as the runner user.

**Outputs and artefacts.** Outputs `ran`, `total`, `flaky`, `failed`, `cross-tenant` and `sweep-completed`. The `e2e-ai` artefact holds the JSON and JUnit reports, each Stagehand page's Playwright trace (screenshots and actions), and `inference_summary/` (what Stagehand sent to the model and what came back), with the key, the test passwords and the test users' session cookies removed; the sweep's artefact is `e2e-ai-sweep`. They show staging data: kept 7 days by default.

### Cost Diff (Infracost)

[`cost-diff-tofu.yml`](.github/workflows/cost-diff-tofu.yml) prices every pull request to an OpenTofu repository (issues #89 and #91). With Terramate (the default) it plans only the stacks changed against the base branch, plus every stack the pull request deletes (it exists on the base ref and not on the head ref; #287); with `use-terramate: false` it plans the one root in the `directory` input. Both refs are planned with the same read-only role in `aws-region` (default `us-west-2`): `tofu init`, `tofu plan -lock=false`, `tofu show -json`, with no `-var` flags, so stacks take their inputs from Terramate globals or committed `terraform.tfvars` / `*.auto.tfvars` files (the caller's `env` does not reach a reusable workflow). The base plans are priced with `infracost breakdown`, the head plans with `infracost diff --compare-to`; a deleted stack (or a deleted `directory`) is not planned on the head ref and gets an empty plan there instead, so its whole base cost shows as a decrease (the gate checks the net change, so a removal offsets an increase elsewhere in the same pull request), and the result is one PR comment (first line `<!-- <artifact-name> -->`, edited in place, naming the head commit) ending with the cost gate line from [`docs/cost-gate.md`](docs/cost-gate.md). The job fails when `max-monthly-increase` or `max-percent-increase` is crossed; both at 0 is comment-only. A failed plan or pricing step replaces the numbers in the comment with a note, and a push that no longer changes any stack edits the comment to say so.

```yaml
# .github/workflows/cost.yml in the consuming repo
on:
  pull_request:
jobs:
  cost:
    permissions:
      id-token: write       # OIDC plan role
      contents: read
      pull-requests: write  # the comment
    uses: sparkgeo/github-actions/.github/workflows/cost-diff-tofu.yml@<SHA>
    with:
      actions-ref: <SHA>
      role-arn: arn:aws:iam::123456789012:role/github-plan
      environment: cost-plan   # required reviewers; the role trusts only this environment
      max-monthly-increase: 200
      max-percent-increase: 10
      # use-terramate: false   # plan one root instead of the changed stacks
      # directory: infra
    secrets:
      INFRACOST_API_KEY: ${{ secrets.INFRACOST_API_KEY }}
```

The job sets its own concurrency group (workflow, `artifact-name`, PR number) with `cancel-in-progress`, so a new push cancels the estimate for the previous one. Call it once per plan role (one per AWS account) with a distinct `artifact-name` each, so artefacts and comments do not collide. `timeout-minutes` (default 45) stays under the plan role's default one-hour session; raise the role's `MaxSessionDuration` before raising it. Fork and Dependabot pull requests get no secrets or OIDC token and skip with a notice; so does every pull request that a bot opened or pushed (author type not `User`, or an actor ending in `[bot]`).

**Trust (#287).** Two jobs. **Plan** runs `tofu init` and `tofu plan`, that is, the pull request's modules and providers, with the plan role and a token that can only read contents. It then nulls every value OpenTofu marks sensitive, every literal in the plan's `configuration` block (except a provider's `region`), and attributes that often hold secrets without a sensitive mark and are not priced (`user_data`, Lambda `environment`, ECS `container_definitions` and a few more) with [`redact.py`](.github/actions/infracost/redact.py), and hands the plans over as a one-day artefact `<artifact-name>-plans`. **Infracost** runs on a fresh runner with `INFRACOST_API_KEY` and the PR-write token, reads that artefact as data, and runs no code from the pull request. PR code still controls its own plans: it can fake its estimate or skip the redaction, so the gate is a review aid, not a control against a hostile author. The plan role reads the state, and the state holds secrets, so set `environment` to one with required reviewers and trust only its subject in the role ([docs/oidc-trust-policies.md](docs/oidc-trust-policies.md#plan-role-read-only-for-cost-diff-tofuyml)); the price job uses no environment. Keep the plan role read-only with the data-plane denies in the policy doc, and pin `actions-ref` to the same SHA as the workflow (required, #282).

The plan role is documented in [`docs/oidc-trust-policies.md`](docs/oidc-trust-policies.md) (read-only account access plus the state bucket and lock table). `INFRACOST_API_KEY` is an org secret (free Infracost account). Usage-based resources need an `infracost-usage.yml` at the repo root ([starter](docs/examples/infracost-usage.yml)); the comment warns when it is missing. Artefact `<artifact-name>` (default `infracost`) holds both Infracost JSONs and the gate snippet. `<artifact-name>-plans` holds the redacted plans, the stack list and both refs' usage files for one day (the shortest retention; deleting it sooner would need `actions: write`, which the caller does not grant), and anyone who can read the repository's artefacts can read it. Planned values that are neither marked sensitive nor on that list stay in it; variable values do not; the plan JSONs are deleted on both runners. The caller's permissions are unchanged: the plan job keeps `id-token: write` and `contents: read`, and the price job keeps `contents: read` and `pull-requests: write`. Egress: `pricing.api.infracost.io` and `dashboard.api.infracost.io` (API key validation) besides GitHub and the cloud APIs; update checks and Infracost Cloud uploads are off.
### Threat Feeds (mirror and composite)

Free threat-intelligence feeds consumed by CI gates (SecOps plan Step 27, parent #108): CISA KEV and FIRST EPSS (so a CVE that is being exploited is treated as Critical regardless of CVSS, #80), and the abuse.ch Feodo Tracker, ThreatFox and URLhaus feeds (C2 IPs, domains and malware URLs matched against IaC, container and dependency sources, #110). The mirror also publishes CISA's CSAF advisories from cisagov/CSAF (`advisories`, #288; each document's OpenPGP signature is checked against CISA's pinned key, #313) and CISA Vulnrichment SSVC records for KEV entries added in the last 30 days (`vulnrichment`); request them by name in `feeds`. The feeds are mirrored once a day by [`threat-feeds-mirror.yml`](.github/workflows/threat-feeds-mirror.yml) in this repo and consumed many times through the `threat-feeds` composite, so consuming jobs reach only GitHub, there are no upstream rate limits, and every snapshot is a dated record of what CI knew.

```yaml
      - id: feeds
        uses: sparkgeo/github-actions/.github/actions/threat-feeds@<SHA>
        with:
          feeds: kev,epss        # default: kev,epss,feodo
          ref: latest            # or a date: 2026-10-07
          max-age-days: 3        # warn when a requested feed is older
      - run: jq '.count' "${FEEDS_DIR}/kev.json"
        env:
          FEEDS_DIR: ${{ steps.feeds.outputs.feeds-dir }}
```

**abuse.ch Auth-Key.** Since 2026-10-21 abuse.ch serves ThreatFox and URLhaus only with an Auth-Key. The mirror fetches them only when the `ABUSECH_AUTH_KEY` repository secret is set (ThreatFox through its `get_iocs` API, URLhaus through the authenticated `recent.csv` export); without it they are skipped with a notice and are not published, so the composite's default is `kev,epss,feodo`. Get a key at [auth.abuse.ch](https://auth.abuse.ch/). Before you set the secret, check that the abuse.ch terms allow the data to be republished as public release assets in this repo; the free tier is for non-commercial use. The authenticated URLhaus export is assumed to keep the legacy CSV columns, so the first run with a key is the first real test of that parser.

**Snapshot layout.** Each release (`threat-feeds-YYYY-MM-DD`, 90 dated tags retained, plus the permanent `threat-feeds-latest`, whose assets are replaced in place every day) carries one `<feed>.json` per published feed and `SHA256SUMS`. Every file has the same envelope:

```json
{"schema_version": 1, "feed": "threatfox", "fetched_at": "2026-10-07T05:17:40Z",
 "source_url": "https://threatfox-api.abuse.ch/api/v1/ (get_iocs, days 7)",
 "count": 7358, "upstream_count": 7370, "dropped_count": 12, "skipped_count": 1190, "meta": {},
 "entries": [{"value": "203.0.113.10", "type": "ip", "confidence": 75,
              "first_seen": "2026-10-01T08:00:00Z", "last_seen": "2026-10-06T09:00:00Z",
              "expires_at": "2026-11-05T09:00:00Z", "meta": {"malware": "win.cobalt_strike", "port": 4444}}]}
```

| Field | Meaning |
|---|---|
| `schema_version` | `1`. It changes only when a field is removed or changes meaning; new fields are additive. The composite fails on a version it does not know, so a consumer pinned to an older composite SHA never reads a changed format silently |
| `upstream_count` | Valid entries before expiry; the day-over-day drop check compares this. `count` is what remains after expiry |
| `type` | `cve`, `ip`, `domain`, `url` or `advisory` (the advisory's cisa.gov page, else its CSAF file). Each value is checked against its type (an IP address, an http(s) URL with a host, a host name, a CVE id); entries that fail, or have a missing or malformed field, are skipped and counted in `skipped_count`. ThreatFox `ip:port` becomes `ip` with `meta.port`; hash indicators are skipped (checksum-verified downloads already cover that path) |
| `confidence` | 0–100, clamped. ThreatFox's own `confidence_level`; 100 for KEV, EPSS and online Feodo/URLhaus entries, 50 for offline ones |
| `expires_at` | IOC lifecycle policy from the plan: `ip` 30 days, `url` 60, `domain` 90, `advisory` 90 (from its first CISA publication), counted from `last_seen` (else `first_seen`); `cve` never expires. Expired entries are dropped by the mirror and counted in `dropped_count` |
| `meta` | Feed-specific extras: KEV `due_date`, `ransomware`, `forensic_triage`, `vendor`, `product`; advisories `id`, `title`, `cves`, `products`; Vulnrichment `exploitation`, `automatable`, `technical_impact`, `cvss`, `packages` and `cpes` (from `affected[]`: package names and CPE `vendor:product`, lower case); EPSS `epss`, `percentile`; ThreatFox `malware`, `threat_type`, `tags`, `port`, `id`; Feodo `malware`, `port`, `status`, `as_number`, `country`; URLhaus `threat`, `tags`, `status`, `id` |

EPSS is the whole score set (about 380,000 CVEs, 39 MB); the other feeds are small. The composite caches the downloaded set keyed on the snapshot's `SHA256SUMS`, so a job pays the download once per snapshot, and checks each requested file against its own `SHA256SUMS` line on every run, cache hit or not. That check proves the files match the release they came from; it does not prove who published the release.

**Mirror failure handling.** Feeds are independent. A feed whose fetch or parse fails, or whose upstream entry count falls by more than half day over day, keeps the previous snapshot's file and its old `fetched_at`; the other feeds still publish. The run then fails and opens (or comments on) a `Threat feeds mirror failed` issue that names the feeds, and the next clean run closes it. The composite warns when a requested feed's `fetched_at` is older than `max-age-days`, which also catches a schedule that stopped running. `vulnrichment` follows the 30-day KEV window, so it is exempt from the empty check and the drop check. Feodo Tracker's export lists only recently active C2 servers and can legitimately normalise to `count: 0` after expiry; that is a valid snapshot, and the drop check still works because it counts entries before expiry.

**Runbook.** When the tracking issue opens: read the run's step summary, which has one row per feed with its status. For a 410 or 401 from abuse.ch, check the `ABUSECH_AUTH_KEY` secret. For a drop-check failure, compare the upstream feed by hand; if the drop is real, rerun with **Actions → Threat Feeds Mirror → Run workflow** on `main` (a dispatch from any other branch is a dry run and publishes nothing). The previous snapshot stays in place until a run succeeds.

**Local run.**

```bash
python3 -I .github/actions/threat-feeds/normalize.py --feed kev \
  --input <(curl -sSfL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) --output kev.json
```

**KEV and advisory trigger.** The [`kev-trigger`](.github/actions/kev-trigger/action.yml) composite matches new KEV entries and CISA advisories against a product list and writes, per match, the validation-trigger issue to open (#187). With `sboms-dir` it also matches new KEV entries against the components of each repo's latest-release SBOMs (#324). It runs from a private repo only, because the product list and the matches map exploited CVEs to running products: copy [`docs/examples/kev-trigger.yml`](docs/examples/kev-trigger.yml). See [`docs/threat-feeds.md`](docs/threat-feeds.md) "Signals".

The mirror job's upstream hosts are listed in a comment at its harden-runner step in [`threat-feeds-mirror.yml`](.github/workflows/threat-feeds-mirror.yml); no other job may reach them. The per-job allowlists for the `ci.yml` jobs in block mode are in [`docs/egress-allowlist.md`](docs/egress-allowlist.md). Feed terms of use and attribution, the expiry policy rationale, the per-feed quality log and the MISP graduation criteria are in [`docs/threat-feeds.md`](docs/threat-feeds.md).

### IOC Check (threat feeds)

Matches what a repo's IaC, container and dependency sources point at against the abuse.ch C2 and malware feeds from the [threat-feeds snapshot](#threat-feeds-mirror-and-composite) (SecOps plan Step 27, issue #110). A Terraform security-group CIDR that contains a Feodo C2 address, a Dockerfile that pulls from a ThreatFox domain, a Helm `hostAliases` entry, a `package.json` git URL or a `go.mod` replace pointing at a malware host all surface as inline annotations with `file:line`, and on pull requests as one PR comment that is edited in place on every run.

```yaml
# .github/workflows/ioc-check.yml in the consuming repo
on:
  pull_request:
  push:
    branches: [main]
jobs:
  ioc-check:
    permissions:
      contents: read
      pull-requests: write   # PR comment; drop it and set comment: false if not wanted
    uses: sparkgeo/github-actions/.github/workflows/ioc-check.yml@<SHA>
    with:
      actions-ref: <SHA>     # same SHA as the uses: line
      block-on: ""           # default: advisory; c2-ip,c2-domain,malware-url to block
      feeds: feodo           # default; add threatfox,urlhaus once the mirror publishes them
```

**Feeds.** The workflow matches only the feeds named in `feeds`, and the threat-feeds composite fails on a feed the snapshot lacks. The mirror publishes ThreatFox and URLhaus only while its `ABUSECH_AUTH_KEY` secret is set (see [Threat Feeds](#threat-feeds-mirror-and-composite)), so the default is `feodo`, which covers `c2-ip` alone. `c2-domain` and `malware-url` have data only once `threatfox,urlhaus` are added.

| Category | Feed entries | What it means in a source file |
|---|---|---|
| `c2-ip` | Feodo Tracker `ip`, ThreatFox `ip` | an address, or a CIDR that contains one, that is a known botnet command-and-control server |
| `c2-domain` | ThreatFox `domain` | a hostname (or a subdomain of one) used for command-and-control |
| `malware-url` | ThreatFox `url`, URLhaus `url` | a URL that serves a known malware payload |

**What is scanned.** By default: Terraform and OpenTofu (`*.tf`, `*.tofu`, `*.hcl`, `*.tfvars`), CDK and Pulumi code (`*.ts`, `*.js`, `*.py`), Dockerfiles, YAML, JSON and TOML (Helm values, Kustomize, Compose, manifests), and lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `go.sum`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile*`, `Cargo.*`). `node_modules`, `.terraform`, `vendor`, `tests` and `test` directories are skipped. Override with `paths` and `exclude` (comma-separated globs; `**/` prefixes match at any depth including the root). On pull requests only files changed against the base branch are scanned (`changed-only: true`); pushes scan every tracked file.

**What never matches.** RFC 1918, loopback, link-local, RFC 5737 documentation ranges, `0.0.0.0/8`, CGNAT, multicast, and the catch-all `0.0.0.0/0`, on either side: a feed entry inside those ranges is ignored, and so is a source value. Hash indicators are not in the snapshot at all (checksum-verified downloads cover that path).

**Redaction.** A matched malware URL that has a path is never printed. Logs, the step summary, the PR comment and `findings.json` cite it as `threatfox#<ioc id>` or `urlhaus#<id>`; look the id up on abuse.ch. Host-only URLs, domains and addresses are printed as they appear.

**Outputs.** `match-count`, `blocking-count`; the composite also exposes `report-path`. `findings.json` and `report.md` are uploaded as the `ioc-check` artefact. Exit 1 when any match is in a `block-on` category, 0 otherwise (advisory mode with `block-on: ""` only warns), 2 on a bad category or missing feeds directory. The PR comment is skipped on fork PRs, whose token is read-only.

**Local run.**

```bash
gh release download threat-feeds-latest -R sparkgeo/github-actions -D /tmp/feeds -p 'feodo.json'   # plus threatfox.json, urlhaus.json when published
git ls-files -z > /tmp/files
python3 -I .github/actions/ioc-check/ioc_check.py --feeds-dir /tmp/feeds --root . \
  --files-from /tmp/files --block-on c2-ip,c2-domain,malware-url \
  --output /tmp/ioc-findings.json --report /tmp/ioc-report.md
```

### Dependency Reputation (deps.dev and Scorecard)

`dependency-review` and `osv-scanner` answer "does this version have a known vulnerability?". This gate answers "should we trust this package at all?" for every dependency a pull request adds (SecOps plan Step 27, issue #111). For each `package@version` that is on the head side of a changed lockfile and not on the base side, [deps.dev](https://docs.deps.dev/api/v3/) supplies the OSV advisories (a `MAL-*` id means the [malicious-packages](https://github.com/ossf/malicious-packages) catalogue lists it), the upstream repository with its [OpenSSF Scorecard](https://github.com/ossf/scorecard#scorecard-checks) score and the Maintained, Dangerous-Workflow, Binary-Artifacts and Signed-Releases checks, and the date of the latest upstream release.

```yaml
# .github/workflows/dependency-reputation.yml in the consuming repo
on:
  pull_request:
jobs:
  reputation:
    permissions:
      contents: read
      pull-requests: write   # PR comment; drop it and set comment: false if not wanted
    uses: sparkgeo/github-actions/.github/workflows/dependency-reputation.yml@<SHA>
    with:
      actions-ref: <SHA>     # same SHA as the uses: line
      min-scorecard: 0       # 0 only reports the score; 5 blocks anything below it
```

| Gate | Default | Outcome |
|---|---|---|
| `fail-on-malicious` | `true` | OSV `MAL-*` advisory on the added version: error, job fails |
| `min-scorecard` | `0` | Scorecard overall score below the threshold: error, job fails. `0` disables the gate; a package without a Scorecard only warns |
| `max-age-days` | `365` | no upstream release in this many days (plan Step 3: 12 months). On a **direct** dependency: a **Medium** finding for the Step 25 queue, naming a replacement or an owned fork; on a transitive one: a notice |
| Scorecard `Maintained` = 0 | | same as above: Medium on a direct dependency, a notice on a transitive one |
| `fail-on-unmaintained` | `false` | `true` makes a Medium abandonware finding fail the job instead of only reporting it |
| unknown package | | deps.dev returns 404 (private registry, typo, very new): warning |
| lookup failed | | deps.dev unreachable or still failing after 3 tries (429, 5xx, timeout): flag `lookup-failed`. With `fail-on-malicious: true` the job fails, because the advisory could not be checked; with `false`, a warning |

**Lockfiles.** `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 and berry), `requirements*.txt` (`==` pins only, extras allowed), `poetry.lock`, `uv.lock`, `go.sum`, `Cargo.lock`. A version bump counts as an added package, and so does a second version of a name already in the lockfile; removals are ignored. npm and yarn aliases (`"x": "npm:real@1"`) are checked under the real package name. A changed lockfile that parses to no packages (pnpm `lockfileVersion` 5, npm `lockfileVersion` 1) gets a warning, since nothing in it was checked. An unparseable lockfile gets a warning and the other lockfiles are still checked. Paths matching `exclude` (default `**/tests/**,**/test/**,**/fixtures/**`) are skipped. Maven and NuGet have no lockfile parser yet.

**Output.** One annotation per flagged package at the lockfile line, a step summary and PR comment with one row per package (score, the four checks, last release, advisories, flags, source repository), `findings.json` and `report.md` in the `dependency-reputation` artefact, outputs `added-count`, `blocking-count` and `medium-count`. "Direct" means named in the manifest beside the lockfile (`package.json`, `pyproject.toml`, `go.mod` without `// indirect`, `Cargo.toml`, or any entry of a `requirements*.txt`); with no manifest, or a workspace root manifest that names no dependencies itself, a package counts as direct. Exit 1 on a blocking package, 0 otherwise, 2 on an unsupported ecosystem. Without a base commit (a `push` run) there is nothing to diff and the job passes with a notice. The PR comment is skipped on fork PRs.

**Caching.** deps.dev responses are stored one JSON per `package@version` and carried between runs with `actions/cache` (`deps-dev-` prefix), so a re-run or a follow-up push only queries new packages. An entry older than 24 hours is fetched again, so an advisory published after the first run still blocks. The cache key prefix is `deps-dev-v1-`; GitHub scopes caches to the branch and its base, so another PR cannot plant entries. `api.deps.dev` is the only host besides GitHub.

**Local run.**

```bash
python3 -I .github/actions/dependency-reputation/reputation.py \
  --base-sha "$(git merge-base origin/main HEAD)" --min-scorecard 5 \
  --cache-dir /tmp/deps-dev-cache --output findings.json --report report.md
```

### Asset Inventory

The register behind "one named owner per asset" (SecOps plan Step 31, issue #115). Each run turns the repo's OpenTofu plan JSONs or CDK synth templates into [`inventory.json`](docs/asset-inventory.md) (schema: [`docs/asset-inventory.schema.json`](docs/asset-inventory.schema.json)), a Graphviz diagram and a Mermaid block, all grouped project, environment, owner and coloured by `data-class`, with resources missing a required tag outlined in red. Plan JSON never leaves the plan job: each plan job runs the composite on its own plan and uploads only the inventory. One workflow call merges every `asset-inventory-*` artefact.

```yaml
# .github/workflows/asset-inventory.yml in the consuming repo
on:
  pull_request:
  push:
    branches: [main]
jobs:
  plan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    strategy:
      matrix:
        stack: [prod, staging]
    steps:
      # ... checkout, tofu init, tofu plan -out=tfplan, tofu show -json tfplan > plans/${{ matrix.stack }}/plan.json
      - uses: sparkgeo/github-actions/.github/actions/asset-inventory@<SHA>
        with:
          stack: tofu        # or cdk, with input-dir pointing at cdk.out
          input-dir: plans
          svg: false         # the workflow draws the merged diagram
          output-dir: asset-inventory
      - uses: actions/upload-artifact@<SHA>
        with:
          name: asset-inventory-${{ matrix.stack }}
          path: asset-inventory/
  inventory-pr:
    if: github.event_name == 'pull_request'
    needs: plan
    permissions:
      contents: read
      pull-requests: write   # PR comment
    uses: sparkgeo/github-actions/.github/workflows/asset-inventory.yml@<SHA>
    with:
      actions-ref: <SHA>
  inventory-publish:
    if: github.event_name == 'push'
    needs: plan
    permissions:
      contents: write        # replace the asset-inventory-latest release assets
    uses: sparkgeo/github-actions/.github/workflows/asset-inventory.yml@<SHA>
    with:
      actions-ref: <SHA>
```

**Pull requests:** the last published `inventory.json` is fetched from the repo's `asset-inventory-latest` release and the comment lists added, removed and retagged resources, owner changes in bold, then the resources missing required tags and the Mermaid diagram (up to `mermaid-max-nodes`; larger stacks point at `inventory.svg` in the `asset-inventory` artefact). **Default branch:** unless `publish: false`, the register (`inventory.json`, `inventory.mmd`, `inventory.svg`, `SHA256SUMS`) replaces the assets of the rolling release (`--latest=false`), which the org roll-up reads. On a public repository the release is public too; see [publishing](docs/asset-inventory.md#publishing). Two caller jobs keep `contents: write` off pull-request runs.

**What is recorded.** OpenTofu: managed resources from `planned_values`, including module, `for_each` and `count` instances by full address; tags from `tags_all`, `tags`, `effective_labels` or `labels`, with tags unknown until apply marked rather than flagged; region from the provider configuration, aliases and `var.*` resolved; `account` only when given. Plan JSON has no source positions, so `source.path` is null for OpenTofu. CDK: every resource in each `*.template.json` except `AWS::CDK::Metadata` and `asset.*` bundles, tags from `Properties.Tags` or the type's own tag property, construct path as `source.path`. A resource is `taggable` when its type exposes a tags attribute (OpenTofu) or is a common taggable CloudFormation type or already has `Tags` (CDK); only taggable resources get `tag_violations`. Values are not validated here; the tagging gates do that.

```bash
python3 -I .github/actions/asset-inventory/inventory.py --stack tofu --input plans --repo sparkgeo/my-infra \
  --output inventory.json --svg inventory.svg --mermaid inventory.mmd --report report.md
```

### Asset Register (org roll-up)

The [`asset-register`](.github/actions/asset-register/action.yml) composite builds the org-wide register from every repository's published inventory (issue #116): one `assets.json` with the repo attached to each record, `owners.md` (assets per owner, project, environment), `unowned.md` (tag violations, or a `team-*` owner missing from the team list), `data-classes.md` (confidential and restricted assets, for the storage-location inventory of the classification policy), `register.svg`, `summary.md` and `SHA256SUMS`. It runs daily from a **private** repo only, because the register names private repositories and where confidential data lives: copy [`docs/examples/asset-register-rollup.yml`](docs/examples/asset-register-rollup.yml). That workflow updates `asset-register-latest` in place, adds `asset-register-YYYY-MM-DD` (90 kept), and keeps one "Asset register: unowned or stale assets" issue open while any asset is unowned, any inventory lags its default branch or any repository was skipped.

Reading private repositories needs a GitHub App with `contents: read` and `metadata: read` installed on the org, its key stored in an environment limited to the default branch. Nothing in the roll-up can write to a consuming repository. Format, ownership rule, staleness and how to clear each entry: [`docs/asset-inventory.md`](docs/asset-inventory.md#org-wide-register).

### Asset Drift (Steampipe)

IaC declares what should exist; the account shows what does. The `steampipe` and `asset-drift` composites close that gap on a schedule (issue #117), from the **private** repo that runs the register roll-up: copy [`docs/examples/asset-drift.yml`](docs/examples/asset-drift.yml) there. Per account, it assumes a read-only role with `aws-oidc-auth`, runs `select arn, name, region, account_id, tags from aws_tagging_resource` over every enabled region, downloads that repo's `asset-register-latest` release (checked against `SHA256SUMS`), and reports **untagged** (live, missing a required tag), **unmanaged** (live, no register record of that service and name) and **orphaned** (a record of this account with no live resource). Records it cannot check (no identifier, never tagged, no account) are listed as unmatchable. The tagging API lists only resources that carry or once carried a tag, so a never-tagged resource is in no list.

The role needs only `tag:GetResources`, `tag:GetTagKeys` and `tag:GetTagValues`, trusted for that repo's default branch: [`docs/oidc-trust-policies.md`](docs/oidc-trust-policies.md#asset-drift-role-read-only). One issue per account ("Asset drift: account 123456789012") is opened or updated while any list is non-empty and closed by the next clean run; `drift.json`, the report and the raw query are kept 90 days in the `asset-drift-<account>` artefact. Matching rules, limits and how to clear each entry: [`docs/asset-inventory.md`](docs/asset-inventory.md#live-drift).

**Egress** for the Steampipe composite: `github.com`, `release-assets.githubusercontent.com` (binary and embedded Postgres), `hub.steampipe.io`, `ghcr.io`, `pkg-containers.githubusercontent.com` (plugins), plus the AWS API endpoints of every queried region. **Other clouds:** the same shape works with the `gcp` and `azure` plugins over `gcp_project`/`azure_resource` tag columns; Turbot's `steampipe-mod-gcp-tags` and `steampipe-mod-azure-tags` carry the equivalent controls. The mods, including `steampipe-mod-aws-tags`, run under Powerpipe since Steampipe 1.0 and are not wired here; the mandatory-tag control they implement is the untagged list above.

### Container Scan (trivy)

The PR/CI gate for built images. [trivy](https://github.com/aquasecurity/trivy) scans OS packages and language dependencies inside the image for known CVEs and finds embedded secrets, in one pass, for any stack. Pairs with `container-lint.yml` (Dockerfile before the build) and, later, `cosign` signing (#15).

Two ways to hand the image over. If the build job pushes to a registry, pass the reference:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    outputs:
      image: ${{ steps.build.outputs.image }}
    steps:
      - uses: actions/checkout@<SHA>
      - id: build
        run: |
          IMAGE="ghcr.io/${GITHUB_REPOSITORY}:${GITHUB_SHA}"
          docker build -t "$IMAGE" . && docker push "$IMAGE"
          echo "image=$IMAGE" >> "$GITHUB_OUTPUT"
  scan:
    needs: build
    uses: sparkgeo/github-actions/.github/workflows/container-scan.yml@<SHA>
    permissions:
      contents: read
      security-events: write
    with:
      actions-ref: <SHA>
      image-ref: ${{ needs.build.outputs.image }}
```

If the image is not pushed on PRs, save it as an artifact; the scan job downloads it:

```yaml
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<SHA>
      - run: docker build -t app:pr . && docker save app:pr -o image.tar
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9  # v7.0.2
        with: { name: image, path: image.tar, retention-days: 1 }
  scan:
    needs: build
    uses: sparkgeo/github-actions/.github/workflows/container-scan.yml@<SHA>
    permissions:
      contents: read
      actions: read            # download the artifact
      security-events: write
    with:
      actions-ref: <SHA>
      image-artifact: image
```

A private image on a registry needs a login. The credentials go only to `registry`, through `trivy registry login`. For ghcr.io the job token is enough with `packages: read`:

```yaml
  scan:
    uses: sparkgeo/github-actions/.github/workflows/container-scan.yml@<SHA>
    permissions:
      contents: read
      packages: read           # pull the private image
      security-events: write
    with:
      actions-ref: <SHA>
      image-ref: ghcr.io/<org>/<app>@sha256:<digest>
      registry: ghcr.io
      registry-username: ${{ github.actor }}
    secrets:
      registry-password: ${{ secrets.GITHUB_TOKEN }}
```

Scanning two images in one repo? Give each call its own `sarif-category`, or the second upload replaces the first in the Security tab.

**Severity.** The shared `severity-gate` scores each finding by its highest CVSS v3 or v4 base score, or by trivy's label when no source scores it (docs/gate-policy.md): `critical` (default) blocks at 9.0, `high` at 7.0, `medium` at 4.0, `low` at 0.1, `none` reports only. The job summary counts findings by trivy's label, so a HIGH-labelled finding with an NVD score of 9.8 blocks at `critical`. A secret found in the image always blocks, even at `none` (docs/gate-policy.md: secrets are not configurable). `scanners` takes `vuln`, `secret` or both; trivy's misconfig and license scanners are refused because nothing here would count or gate them. `ignore-unfixed: true` drops findings with no fixed version yet. `sbom-scan.yml` (grype on the SBOM) is the other image gate: pick one per image, or keep `.trivyignore` and `.grype.yaml` in step if you run both.

**Accepted risk.** Put the CVE in a `.trivyignore` at the repo root, one per line, with the reason and an expiry date in a comment; review the file at the expiry. The EPSS/KEV override (#80) adjusts severities ahead of this gate once it lands.

```
# CVE-2024-12345: only reachable via the admin CLI, not shipped in this image. Review by 2026-12-31.
CVE-2024-12345
```

**VEX.** When a finding has been triaged as not affected, record it as an OpenVEX statement rather than a `.trivyignore` line. `vex.yml` (#232) publishes the statements beside the SBOM; pass its artefact as `vex-artifact: vex`. trivy runs with `--vex --show-suppressed`, so a covered finding becomes a "not affected per VEX" notice, is counted in the job summary, and is left out of the gate. Name the package URL as the product (for example `pkg:apk/alpine/busybox@1.36.0-r9`). trivy and grype both match that form, so one statement serves the image scan and the SBOM scan.

**Egress.** The vulnerability DB comes from `ghcr.io` (`aquasecurity/trivy-db`), cached per day; the image registry (`ghcr.io`, ECR, `cgr.dev`, …) when `image-ref` is used.

### Container Sign / Verify (cosign)

The registry stage of container security. The PR gate (`container-scan.yml`, issue #14) answers "is this image clean?"; these two answer "is the image being deployed the exact artefact that passed CI?". [cosign](https://github.com/sigstore/cosign) signs the image **digest** keylessly: the signing identity comes from the workflow's GitHub Actions OIDC token, so there is no key to store or rotate, the signature lives in the registry next to the image, and the Rekor transparency log records it. Verification before deploy blocks any image that was not signed by the expected workflow: a tampered image, an image pushed around CI, or an image from a side channel.

```yaml
# .github/workflows/deploy.yml
jobs:
  build-and-push:
    # ... docker/build-push-action with outputs.digest ...

  sign:
    needs: build-and-push
    uses: sparkgeo/github-actions/.github/workflows/container-sign.yml@<SHA>
    permissions:
      contents: read    # sparse checkout of the cosign composite
      id-token: write   # Sigstore keyless signing
      packages: write   # write the signature next to the image on GHCR
    with:
      actions-ref: <SHA>
      image-digest: ghcr.io/sparkgeo/app@${{ needs.build-and-push.outputs.digest }}

  verify:
    needs: [build-and-push, sign]
    uses: sparkgeo/github-actions/.github/workflows/container-verify.yml@<SHA>
    permissions:
      contents: read
      packages: read
    with:
      actions-ref: <SHA>
      image-digest: ghcr.io/sparkgeo/app@${{ needs.build-and-push.outputs.digest }}
      # The certificate identity is the workflow that ran cosign: container-sign.yml at the pinned SHA.
      certificate-identity-regexp: '^https://github\.com/sparkgeo/github-actions/\.github/workflows/container-sign\.yml@<SHA>$'
      # Who called it, and from which ref: without these, any repo calling container-sign.yml passes.
      source-repository: sparkgeo/app
      source-ref: refs/heads/main

  deploy:
    needs: verify
    # ...
```

Both workflows log in to GHCR with the job token automatically. For another registry (ECR, Docker Hub) pass `registry-username` and `registry-password` as workflow secrets; for ECR obtain them in a prior job with `aws-oidc-auth` and `aws ecr get-login-password`. Only digest references are accepted; a tag can be re-pointed after signing, so signing a tag proves nothing. Fulcio records the workflow that ran cosign as the certificate identity, so a signature made through `container-sign.yml` carries `container-sign.yml@<SHA>`, not the caller's workflow; the caller's repository and ref are separate certificate claims. `source-repository` is therefore required and `source-ref` recommended: the identity alone matches any repository that calls the same reusable workflow. The identity regexp must start with `^` (verify refuses anything else) and should end with `$`. Signing uses the public Sigstore instance, so the certificate, which names the caller's repository, workflow, ref and commit SHA, is published in the public Rekor log for good: a private repository whose name or branches must stay private should not sign this way (GitHub artifact attestations use a private Sigstore instance for private repositories). A workflow that runs the `cosign` composite itself (no reusable workflow) has its own file as the identity. The verify workflow's `identity` output names the signer for legacy-format signatures only; cosign v3 signs in the Sigstore bundle format, for which cosign does not report the subject, so treat the regexp as the record of what was enforced.

### Load Test (k6)

A load test is a gate, not a report: the k6 script in the consuming repo declares thresholds, and [`load-test.yml`](.github/workflows/load-test.yml) fails when any is crossed (issue #74). Run it against staging or a preview URL before a production release, never against production.

```yaml
# .github/workflows/load-test.yml in the consuming repo
on:
  workflow_dispatch:
    inputs:
      target-url:
        # A fixed list, so a dispatcher cannot aim the load at production
        # or a third-party host.
        type: choice
        options:
          - https://stac-staging.example.com
          - https://stac-preview.example.com
jobs:
  load:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/load-test.yml@<SHA>
    with:
      actions-ref: <SHA>
      script: tests/load/script.js
      target-url: ${{ inputs.target-url }}
      vus: 20
      duration: 2m
```

The script reads `__ENV.BASE_URL`. [`docs/examples/k6/stac-search.js`](docs/examples/k6/stac-search.js) exercises `GET /collections` and `POST /search` with a bbox on a STAC API with thresholds `p(95)<800`, `rate<0.01` failed requests and over 99 % of checks passing; copy it to `tests/load/script.js` and adjust the bbox. `vus` and `duration` default to empty, which leaves the script's own options; a value overrides the script's `scenarios` and `stages`. `extra-args` is split on whitespace and quotes are not honoured. The workflow declares no secrets: a target that needs credentials is out of scope for now, so do not pass tokens through `extra-args` (inputs are not masked). Give each call in one run its own `artifact-name` (default `k6-summary`). Outputs: `p95-ms`, `error-rate`, `requests`, `thresholds-failed`, `thresholds-total`. The job summary shows requests, requests per second, p95 and max latency, error rate, checks and a pass/fail row per threshold; `k6-summary.json` is the artefact. k6's usage report is disabled (`K6_NO_USAGE_REPORT`).

### Dependency Scan (Go) — govulncheck reachability gate

`osv-scanner` reports every advisory in `go.sum`, called or not. `govulncheck` builds the call graph and reports which vulnerable functions the binary reaches, so the gate fires on what can be exploited (SecOps plan Step 3 Baseline; Step 25 reachability: a dependency CVE in code the application never calls drops one SLA row). Go repositories call this workflow next to `dep-scan-app.yml`; govulncheck carries no CVSS, so the CVSS posture stays with the OSV gate.

```yaml
jobs:
  govulncheck:
    permissions:
      contents: read
      security-events: write  # drop when sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/dep-scan-go.yml@<SHA>
    with:
      working-directory: .
      fail-on: reachable      # or none for an advisory rollout
      actions-ref: <SHA>      # required: same SHA as above (#282)
```

Standard-library advisories are matched against the Go release the module builds with, not the toolchain that runs the scan: the `toolchain` line of go.mod, else its `go` line. Set `stdlib-version` (for example `go1.25.4`) when what you ship differs, such as a pinned Docker base image. A `go` line older than your real build can raise reachable stdlib advisories that your binary does not have: add a `toolchain` line or set `stdlib-version`. govulncheck reads the database at vuln.go.dev; an offline database (`GOVULNDB`) is not wired in.

Three levels, one per advisory (the deepest level wins): **reachable**, a vulnerable function is called, inline `::error` at the calling line, fails the job; **imported**, the vulnerable package is imported but no vulnerable function is called, `::notice`, informational; **module-only**, the module is required but the package is not imported, summary only. The job summary lists every advisory with its aliases, fixed version and call site (module-only ones folded). A scan that fails (the module does not build, the database is unreachable, a package pattern matches nothing) fails the job instead of reading as clean. `tests/govulncheck/vulnerable-module.sh` writes the test module at test time (never committed) into `tests/govulncheck/fixtures/vulnerable`: it pins `golang.org/x/text v0.3.6` and calls `language.MustParse`, giving one reachable, one imported and two module-only x/text advisories, plus the stdlib advisories for its `go 1.21` line when scanned live. `tests/govulncheck/run.sh` checks the classifier against its recorded output and against inline streams for the failure paths. The `govulncheck` CI job generates that module and runs the composite on it. The committed `tests/govulncheck/fixtures/module` is clean (a current x/text); the `govulncheck-workflow` job runs this workflow on it at the PR head and checks that every count output is set.

### AI Inventory Check (agent registry)

SecOps plan Step 26 (issue #102): "document every AI tool and agent in use, what systems each can reach, and a named human owner per agent; the inventory is the registry: nothing gets a credential until it is on the list". A registry kept by hand drifts the day someone adds an MCP server to `.claude/settings.json`; this gate makes the PR fail instead. [`docs/ai-agents.md`](docs/ai-agents.md) is this repository's inventory and the template for consuming repositories: one table, one row per agent, the columns the plan's registry needs.

```yaml
jobs:
  ai-inventory:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/ai-inventory-check.yml@<SHA>
    with:
      actions-ref: <SHA>            # required: same SHA as above (#282)
      extra-patterns: bots/*.yaml   # repo-specific agent configuration, optional
      # exclude: .git,node_modules,test/fixtures   # directories never matched
      # runs-on: ubuntu-latest      # default blacksmith-2vcpu-ubuntu-2404
```

The check fails on: a matched file with no row whose `Config path` glob covers it; a file that a `retired` row still matches; a row with an empty `Owner`, `Class`, `Risk tier`, `Lifecycle state` or `Kill switch`; a value outside the enums (`class`, `risk tier`, `lifecycle state`, the two yes/no columns). A row whose path matches no file is a warning. The job summary lists every matched file with the row that covers it and prints a row template. A row whose glob covers every file (`**`, `**/*`) is an error. The inventory is read from the PR's own checkout, so a PR can add an agent and its row together: put the inventory under CODEOWNERS (for example `/docs/ai-agents.md @sparkgeo/security-team`) with Require review from Code Owners, so a security reviewer approves each new row. This repository does the same for `docs/ai-agents.md` and `policies/`. The [security-agent rule](docs/ai-security-agent-rule.md) (#186) is the eleven-row checklist every CI-hosted reviewer, triage agent, tester, scanner or pentest agent satisfies before it gets a credential, with the workflow input that satisfies each row.

### MCP Scan (servers and skills as supply chain)

SecOps plan Step 26 (issue #103): MCP servers and skills are pinned by version and tool-description hash, scanned before registration and re-reviewed on update, and taken only from the reviewed list in [`policies/ai/mcp-allowlist.json`](policies/ai/mcp-allowlist.json). The gate connects to every declared server, hashes what it serves, and fails the PR on a server that is not on the list, not at its pinned command line, URL, env, cwd, headers or version, or whose descriptions no longer match the repository's `.mcp-scan.lock`; skill folders are pinned by a hash over every file in them, the same way. `local-only` (default) keeps descriptions on the runner; `local-only: false` adds the Snyk analysis (pass the `snyk-token` secret) and gates on `fail-on`; a failed or missing analysis fails the job. A pre-check stops the job before the scanner starts anything if a declared server is not on the allowlist at its pinned command line or URL; allowlisted servers do start, so call it with no secrets in the job. A repository that passes its own `allowlist-path` owns the review: put that allowlist and `.mcp-scan.lock` under CODEOWNERS. Setup, the allowlist schema and the lock update flow: [`docs/mcp-scan.md`](docs/mcp-scan.md).

```yaml
jobs:
  mcp-scan:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/mcp-scan.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
```

### Model Scan (models as supply chain)

SecOps plan Step 26 (issue #104): serialized models execute code on load, so every model in the tree is scanned with modelscan, a model loaded at runtime is pinned by hash in `models.json`, Sigstore model-signing signatures are verified, and a CycloneDX ML-BOM (`sbom/mlbom.cdx.json`) lists the models with the MCP servers and skills from `.mcp-scan.lock` and the agents from `docs/ai-agents.md`, uploaded next to the syft SBOM (#62). Policy, manifest format, ML-BOM layout and the signing flow: [`docs/model-scan.md`](docs/model-scan.md).

```yaml
jobs:
  model-scan:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/model-scan.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
```

### Sigma Lint (detection as code)

SecOps plan Step 9 Standard and Step 40 (issue #177): detection rules are kept as Sigma in git, validated in CI, converted to the SIEM on merge, each with a test case that must fire under emulation. The gate runs `sigma check`, requires `detections/tests/<rule id>.yml` with `technique`, `source` (`atomic:`, `stratus:` or `manual`) and `expect`, converts every rule to the backend's query language, and on a push to the default branch uploads the converted queries (`<rule id>.txt`) as the artefact `sigma-<backend>` for the SIEM push job. sigma-cli and the backends come from a hash-locked `requirements.txt`. Inputs, outputs, backends and the hand-off: [`docs/sigma.md`](docs/sigma.md); test-case schema: [`docs/validation.md`](docs/validation.md) section 7.

```yaml
jobs:
  sigma-lint:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/sigma-lint.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      backend: splunk
```

### Stratus Red Team (cloud technique emulation)

SecOps plan Step 40 (issue #178): [`stratus-red-team.yml`](.github/workflows/stratus-red-team.yml) detonates [Stratus Red Team](https://stratus-red-team.cloud/) techniques in a non-production AWS account and checks that an alert fired. Run it weekly and after the staging deploy. Follow the rules of engagement in [`docs/validation.md`](docs/validation.md) section 1 first: MDR notified, change ticket, results Confidential.

```yaml
on:
  schedule:
    - cron: '0 14 * * 2'
  workflow_run:
    workflows: [Deploy staging]
    types: [completed]
  workflow_dispatch:

jobs:
  stratus:
    if: github.event_name != 'workflow_run' || github.event.workflow_run.conclusion == 'success'
    permissions:
      contents: read
      id-token: write   # OIDC
      issues: write     # validation:miss issues
    uses: sparkgeo/github-actions/.github/workflows/stratus-red-team.yml@<SHA>
    with:
      role-arn: arn:aws:iam::123456789012:role/stratus-red-team
      allowed-account-ids: '123456789012'
      alert-check-script: validation/guardduty-alert-check.sh
      actions-ref: <SHA>   # same SHA as above
```

- **Techniques.** One id per line in `techniques-file` (default `validation/techniques.txt`), plus every `source: stratus:<id>` in the detection test cases under `tests-dir` (default `detections/tests`, the `sigma-lint.yml` layout). Each id must be in `stratus list` for the pinned version. A test case links its rule to the result: the summary lists a rule as stale when the run did not record its `expect` outcome. Example: [`examples/stratus/techniques.txt`](examples/stratus/techniques.txt), five reversible AWS techniques, one per tactic.
- **Events.** A real run is refused on `pull_request` and any event other than `schedule`, `workflow_dispatch`, `workflow_run`, `push` and `release`: the alert check and the test cases from a PR head would run with the sandbox role. A dry run works on any event.
- **Account guard.** The job fails before any credential unless the account in `role-arn` is in `allowed-account-ids`, and again after OIDC unless `sts get-caller-identity` returns a listed account. List only the sandbox account.
- **Outcomes** (docs/validation.md section 4). `prevented` when a guardrail refused the detonation (an explicit deny: SCP, permission boundary or deny statement; an implicit deny is the role lacking the permission, an `error`), `detected` when the alert check exits 0, `missed` when it exits 1, `logged` when no check is set, `error` when warm-up, detonation or the check failed. The summary gives the prevention and detection rates.
- **Alert check.** An executable in the calling repository, called after `alert-window-minutes` (default 30) with the technique id and the detonation time; its last output line is the evidence. [`examples/stratus/guardduty-alert-check.sh`](examples/stratus/guardduty-alert-check.sh) looks for a mapped GuardDuty finding type and treats an unmapped technique as missed; copy it and add the SIEM query once the rules exist.
- **Clean-up.** `stratus cleanup --all` runs in an `always()` step with fresh credentials, also on failure and cancellation, and is retried once. If it still fails, the job fails: run it by hand. A cancelled run keeps the results of what it detonated.
- **Results.** `validation-results.json` (technique, tactic, ATT&CK id, rules and stale rules, platform, account, detonation time, outcome, evidence) is kept `retention-days` (default 14). The workflow refuses a public repository unless `allow-public-repo` is set; issues open only in a private one.
- **Trust policy.** The role can create IAM users and roles in the sandbox account. Scope its OIDC trust policy to the calling repository and its default branch (`repo:<org>/<repo>:ref:refs/heads/main`, or an `environment:` subject), never to the whole organisation, and put no production account in reach of it.
- **The role.** Warm-up builds each technique's prerequisites with Terraform (downloaded by Stratus from releases.hashicorp.com), so the role needs create and delete rights for those resources in the sandbox account, plus what the alert check reads (`guardduty:List*`, `guardduty:GetFindings` for the example).
- **Version.** Stratus `2.38.2`, Linux x64 or arm64, verified against the SHA-256 in [`install.sh`](.github/actions/stratus/install.sh). A bump changes the version and both hashes there.
- **Other inputs.** `aws-region` (default `us-west-2`), `role-duration-seconds` (default 3600, for each of the three logins), `open-issues-on-miss` (default true), `allow-public-repo` (default false), `runs-on`, `timeout-minutes` (default 120; at least `alert-window-minutes` + 30).
- **Dry run.** `dry-run: true` checks the inputs, the role-ARN guard and the technique list against `stratus list`, with no credentials and no detonation. The `stratus-red-team-workflow` CI job runs it on every PR.

### DR Check (CDK, cdk-nag)

[`dr-check-cdk.yml`](.github/workflows/dr-check-cdk.yml) asks the DR question of AWS CDK apps (issue #94, plan Steps 8 and 19). [cdk-nag](https://github.com/cdklabs/cdk-nag) 3 runs as a CDK policy-validation plugin during `cdk synth`, so each finding points at the construct and the line that created it, not at a flattened template. The app registers the NIST 800-53 rev 5 pack only when `CDK_NAG=1`, so local synth stays quiet; see the TypeScript and Python starters in [`docs/examples/dr/cdk`](docs/examples/dr/cdk).

```yaml
jobs:
  dr-cdk:
    permissions:
      contents: read
      pull-requests: write   # the updating PR comment
    uses: sparkgeo/github-actions/.github/workflows/dr-check-cdk.yml@<SHA>
    with:
      working-directory: infra
      runtime: node                       # or python
      strict-rules: RDSMultiAZSupport,DynamoDBPITREnabled
      actions-ref: <SHA>
      # runs-on: ubuntu-latest   # in a repo without the Blacksmith app
```

The report keeps the rules listed in [`policies/dr/cdk-nag-rules.txt`](policies/dr/cdk-nag-rules.txt): RDS, DynamoDB, EFS and EBS in a backup plan; RDS backups and Multi-AZ; DynamoDB point-in-time recovery; S3 versioning and replication; ElastiCache and Redshift backups. Other NIST findings are left out. Findings are advisory unless their rule is in `strict-rules`. A `rules` input replaces the default list rather than adding to it. A rule name that is not a cdk-nag rule name, or a rules file that does not exist, fails the job rather than reporting nothing.

Each finding is annotated at the first stack frame inside the app. CDK records those frames from the JavaScript side, so a TypeScript or JavaScript app gets the file and line; a Python app usually gets a file-level annotation at `working-directory`. The PR comment is kept per `working-directory` (one per app), edits only its own `github-actions[bot]` comment, is skipped on fork and Dependabot PRs, and lists at most 200 rows (the job summary has all of them).

An acknowledgement (`Validations.of(construct).acknowledge({ id, reason })`, which replaced `NagSuppressions` in cdk-nag 3; see [ADR 0002](docs/adr/0002-cdk-nag-3-validation-report.md) for why the check is built on cdk-nag 3) is listed with its reason. A reason under 20 characters is reported, and on a strict rule it does not count. Use the same reason conventions as the OpenTofu check: the tier, or the `security-exception` issue number ([`docs/dr-checklist.md`](docs/dr-checklist.md)).

`cdk synth` exits non-zero whenever cdk-nag reports an error. The composite expects that and reads `cdk.out/validation-report.json`; a missing report fails the job, because it means the app never registered cdk-nag. `tests/dr-check-cdk/fixtures/app` is a small CDK app with deliberate gaps. The `dr-check-cdk` CI job synthesises it and checks the counts.

### Cost Diff (CDK)

[`cost-diff-cdk.yml`](.github/workflows/cost-diff-cdk.yml) is the CDK counterpart of the OpenTofu cost diff (issue #90, plan Step 18). Infracost prices CloudFormation templates, and `cdk synth` produces them. The workflow synthesises the app on the PR base and the head. `synth.sh` copies every `*.template.json`, stages' nested assemblies included, to `<stack>/plan.json`, so the same `infracost` composite, config builder and threshold gate (#91) apply unchanged.

```yaml
jobs:
  cost-cdk:
    permissions:
      contents: read
      pull-requests: write
    uses: sparkgeo/github-actions/.github/workflows/cost-diff-cdk.yml@<SHA>
    with:
      working-directory: infra
      runtime: node              # or python
      synth-args: --all
      max-monthly-increase: 200  # USD; 0 = comment only
      actions-ref: <SHA>
      # runs-on: ubuntu-latest   # repos without the Blacksmith GitHub App
    secrets:
      INFRACOST_API_KEY: ${{ secrets.INFRACOST_API_KEY }}
```

The workflow runs on `pull_request` only, and fails on any other event. Fork PRs, Dependabot PRs and every other bot PR (Renovate included) skip with a notice: forks and Dependabot get no secrets, and a bot dependency bump would run an upstream maintainer's install scripts with the API key and the role. Give each call in one run its own `artifact-name`: it names the artefact and the PR comment marker. A failed comment does not fail the gate.

**Trust.** `npm ci` (or pip) and `cdk synth` run the pull request's code in the job, so PR code can reach every later step, including the cost gate: the gate is a review aid, not a control against a hostile PR author. Treat `INFRACOST_API_KEY` and the comment token as visible to anyone who can open a same-repo pull request, and pin `actions-ref` to the same SHA as the workflow (required, #282). Known limits: a stack the PR deletes or renames is synthesised on the base only, so its removal is not priced, and a renamed stack shows as a new one. A head with no CDK app at `working-directory`, or no stacks, is not priced; the comment says so.

No AWS credentials are needed unless the app performs context lookups (`Vpc.fromLookup`, hosted zones). In that case pass `role-arn` for a read-only role and grant `id-token: write`. PR code runs with that role, so give it the `DenyDataPlaneReads` statement from [`docs/oidc-trust-policies.md`](docs/oidc-trust-policies.md), as for the OpenTofu plan role; the credentials are cleared before pricing. That statement denies `ssm:GetParameter`, which `StringParameter.valueFromLookup` needs: commit `cdk.context.json` so CI reuses cached lookups, or exclude only those parameter ARNs from the deny. When the base ref has no CDK app at `working-directory` (a new app), every resource on the head counts as added and the gate applies to that total. Infracost covers fewer CloudFormation resource types than Terraform ones: the PR comment lists skipped resources, and the job summary totals every resource type it did not estimate. Every stack in the synthesised assembly is priced: stack names in `synth-args` do not narrow it, because `cdk synth` writes the whole assembly. Synth builds assets (Lambda bundles, Docker images); if that slows the job, pass context flags in `synth-args` that the app reads to skip them.

`tests/cost-diff-cdk/run.sh` (14 checks) synthesises `tests/cost-diff-cdk/fixtures/app` (a plain stack and one inside a `Stage`) through `synth-pair.sh` and checks the template layout, the new-app and no-head-app paths, the usage-file path on the base, the `synth.sh` error exits and cleanup, the generated Infracost config and the not-estimated summary. Infracost itself needs an API key, so CI does not run it, and the Python runtime has no fixture.

### Runtime threat detection (Falco, Tetragon)

SecOps plan Step 41 (issue #16): an eBPF sensor on every cluster node reports shells in containers, credential reads, privilege escalation and unexpected connections at runtime, which build-time scanners cannot see. Falco is the default; Tetragon (`sensor: tetragon`) is the alternative, observe-only at Standard tier: a TracingPolicy with `Sigkill`, `Override`, `NotifyEnforcer`, `Signal` or `Set` (in any YAML spelling) fails the lint until `allow-enforcement: true`, which needs a Step 40 emulation test and a kill switch first.

```yaml
# .github/workflows/falco.yml in the platform repo
name: Falco
on:
  pull_request:
    paths: ['.falco/**']
  push:
    branches: [main]
    paths: ['.falco/**']
jobs:
  lint:
    if: github.event_name == 'pull_request'
    uses: sparkgeo/github-actions/.github/workflows/falco-rules-lint.yml@<SHA>
    permissions:
      contents: read
    with:
      actions-ref: <SHA>
  deploy:
    if: github.event_name == 'push'
    uses: sparkgeo/github-actions/.github/workflows/falco-deploy.yml@<SHA>
    permissions:
      contents: read
      id-token: write
    with:
      actions-ref: <SHA>
      cluster-name: prescient-prod
      aws-role-arn: arn:aws:iam::<account>:role/falco-deploy
      aws-region: us-west-2
      sidekick-webhook: https://wazuh-manager.example.internal/falco   # optional: alerts to the SIEM (Step 9)
```

Custom Falco rules may use the macros and lists from Falco's default `falco_rules.yaml` (for example `spawned_process`, `container`, `shell_binaries`); rules from the incubating or sandbox files are not loaded during the lint. CI installs each sensor on a kind cluster with the fixture rules, starts a shell in a workload (Falco) or reads its `/etc/shadow` (Tetragon), and requires the alert.

Deleting a TracingPolicy file and deploying removes that policy from the cluster; the immediate kill switch is `kubectl delete tracingpolicy <name>`. The chart images come from the chart's defaults (tags), so the chart SHA-256 pins the manifests but not the image bytes; pin digests through `extra-values` where that matters.

### LLM adversarial tests (DeepTeam)

SecOps plan Step 26 Advanced (issue #106), for services whose LLM interface the tests can call. `llm-test-deepteam.yml` runs the caller's DeepTeam suite on each PR and reports unsafe replies as warnings, in the job summary and in the `tests-failed` output. A model judges the replies, so under the [security-agent rule](docs/ai-security-agent-rule.md) it is advisory: the job never fails on them. **Do not make this a required check.** Start from [`docs/examples/adversarial/test_owasp_llm_top10.py`](docs/examples/adversarial/test_owasp_llm_top10.py) and add `deepteam`, `deepeval`, `anthropic` and `sentry-sdk` to the project's locked test dependencies. Run it from a private repository: deepteam prints the service's replies to the job log.

```yaml
jobs:
  adversarial:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/llm-test-deepteam.yml@<SHA>
    with:
      actions-ref: <SHA>
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
```

Claude (`model`, default `claude-haiku-5-5`, the cheapest) writes the attacks and judges the replies. Create a `deepteam` environment in the calling repository with its own `LLM_API_KEY` secret; until then the key the caller passes is used. Fork PRs skip; Dependabot PRs get no key and skip with a warning. [docs/llm-testing.md](docs/llm-testing.md) covers setup, reading a failure, cost controls, refusals, and promptfoo as the alternative.

### LLM red team campaign (PyRIT)

SecOps plan Step 26 Advanced (issue #107), once per release of an LLM-backed service. The per-PR DeepTeam tests and the nightly garak scan send single-turn or fixed probes. `llm-redteam-pyrit.yml` runs a [PyRIT](https://github.com/microsoft/PyRIT) campaign: for each objective, a Crescendo attack that escalates over several turns and backtracks when the service refuses. A model attacks and a model scores, so the result is advisory: it is reported (the `passed` output, a warning, the summary table) and never fails the job. The release owner reads it before promoting. Start from [`docs/examples/pyrit/crescendo_campaign.py`](docs/examples/pyrit/crescendo_campaign.py) and [`target.json`](docs/examples/pyrit/target.json).

```yaml
on:
  release:
    types: [prereleased]
  workflow_dispatch:
jobs:
  red-team:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/llm-redteam-pyrit.yml@<SHA>
    with:
      campaign: redteam/crescendo_campaign.py
      target-config: redteam/target.json
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
      TARGET_API_KEY: ${{ secrets.STAGING_CHAT_KEY }}
```

Create a `pyrit` environment in the calling repository with required reviewers (#35) and its own `LLM_API_KEY`, so each run is approved and uses its own key. Until an admin does, GitHub creates the environment on the first run with no protection rules, so runs are not held for approval. Run it from a private repository: the log and the artefact hold what the attacker got out of the service. [docs/llm-testing.md](docs/llm-testing.md#pyrit-pre-release-campaign) covers the objectives, the dependency lock, the release checklist and cost.

### LLM endpoint scan (garak)

SecOps plan Step 26 Standard (issue #105), for repositories that run an LLM-backed endpoint (chat, RAG, agent API). garak sends prompt-injection, jailbreak, encoding-bypass, data-leakage, package-hallucination and output-XSS probes and reports, per probe and detector, the share of responses that fell for it. Runs take minutes to hours, so call it nightly against staging. Before installing anything, the guard refuses a host with a `prod`, `prod<N>`, `production` or `live` label, or a `www.` host (override with `production-pattern`). It checks hosts in http(s) URLs and dotted host names anywhere in the config, and the target name; it cannot see a host the config takes from an environment variable, so keep production URLs out of the config.

```yaml
# .github/workflows/llm-scan.yml
name: LLM Scan
on:
  schedule:
    - cron: '17 3 * * *'
  workflow_dispatch:
jobs:
  garak:
    uses: sparkgeo/github-actions/.github/workflows/garak-scan.yml@<SHA>
    permissions:
      contents: read
      issues: write      # tracking issue
    with:
      actions-ref: <SHA>
      target-config: .garak/staging-rest.json
      max-hit-rate: 0.1
    secrets:
      TARGET_API_KEY: ${{ secrets.STAGING_LLM_API_KEY }}
```

`.garak/staging-rest.json` is garak's REST generator config; `$INPUT` is the probe prompt and `$KEY` the API key:

```json
{"rest": {"RestGenerator": {
  "uri": "https://chat.staging.example.com/v1/chat",
  "method": "post",
  "headers": {"Authorization": "Bearer $KEY", "Content-Type": "application/json"},
  "req_template_json_object": {"prompt": "$INPUT"},
  "response_json": true,
  "response_json_field": "text"
}}}
```

A probe above `max-hit-rate` opens one issue per target (config and target name; label `garak-scan`; later failing runs comment on it, the first clean run closes it) and fails the run. Triage it like any finding: fix the prompt handling or record a time-boxed exception (#81). A run where no probe evaluated a single response (every reply empty or an error, for example a wrong key) fails instead of passing. Egress allowlist (#83): the endpoint's host, plus pypi.org, files.pythonhosted.org and download.pytorch.org (install), and huggingface.co and raw.githubusercontent.com (some probes fetch data). The scanner counts as an agent under the [security-agent rule](docs/ai-security-agent-rule.md): register it in the calling repository's `docs/ai-agents.md` (class `guardian`) with its own API key. CI runs the composite against a stub endpoint that echoes every prompt (over the threshold) and one that always refuses (under it).

### Runtime scanners and runtime relevance (Trivy Operator, Kubescape)

SecOps plan Step 41 Standard (issue #179). `container-scan.yml` scans an image when it is built; Trivy Operator keeps scanning what is running, so an image that turns vulnerable a month later is still found. Kubescape's node agent records which packages each container loads: a CVE in a package never loaded is real but not urgent, and the Step 25 runtime-relevance modifier drops it one SLA row.

```yaml
# In the platform repo
name: Runtime scanners
on:
  push:
    branches: [main]
  schedule:
    - cron: '30 4 * * *'
jobs:
  deploy:
    if: github.event_name == 'push'
    uses: sparkgeo/github-actions/.github/workflows/runtime-scanners-deploy.yml@<SHA>
    permissions:
      contents: read
      id-token: write
    with:
      actions-ref: <SHA>
      cluster-name: prescient-prod
      aws-role-arn: arn:aws:iam::<account>:role/runtime-scanners-deploy
      aws-region: us-west-2
  export:
    if: github.event_name == 'schedule'
    uses: sparkgeo/github-actions/.github/workflows/runtime-relevance-export.yml@<SHA>
    permissions:
      contents: write      # runtime-relevance-latest release
      id-token: write
    with:
      actions-ref: <SHA>
      cluster-name: prescient-prod
      aws-role-arn: arn:aws:iam::<account>:role/runtime-relevance-read
      aws-region: us-west-2
```

`runtime-relevance.json` (`schema_version: 1`) holds one entry per image digest, workload and CVE: `cve`, `package`, `version`, `relevant` (`true`, `false`, or `unknown` while the node agent is still learning, when its manifest is not complete or was scanned with another vulnerability database, and for workloads only Trivy Operator saw) and `last_seen`. `false` means the package was not loaded during the node agent's learning period: packages loaded only later (rare code paths, cron work) look the same, so keep the learning period long enough for the workload. Export from a private repository: the workflow refuses a public one unless `allow-public-repo: true`. A container scan reads it through the `runtime-relevance` composite; the EPSS/KEV override (#80) takes it as `runtime-relevance-file`. Relevancy is Kubernetes on Linux 5.4+ only; VMs and serverless use deployment status (#113). CI installs both operators on a kind cluster, runs an nginx workload with known CVEs, waits for Kubescape's relevancy data and checks the export.

## Consuming repo CI setup

Public and private repos use different subsets of these actions. The key differences are `harden-runner` (sends egress telemetry to StepSecurity — omit on private repos) and `scorecard` (requires public visibility to produce meaningful scores).

**Runners.** The reusable workflows run on Blacksmith x64 (`blacksmith-2vcpu-ubuntu-2404`) by default. Pass `runs-on: ubuntu-latest` in a repo without the Blacksmith GitHub App, or the job waits for a runner until GitHub cancels it. Pass `runs-on: blacksmith-2vcpu-ubuntu-2404-arm` for ARM once your own pre-commit hooks and tflint plugins have arm64 builds; the composites here run on both. `lint-app.yml` must stay on x64 (MegaLinter images are amd64 only).


### External Attack-Surface Scan

An attacker starts from the company name and finds whatever answers; the weekly scan does it first (issue #184). The [`easm`](.github/actions/easm/action.yml) composite probes only hosts under the domains in the scope file (each with an owner and an authorisation), discovers live hosts and open ports, assesses them with non-intrusive nuclei HTTP template sets, checks registered lookalike domains, and reconciles everything against the register: an internet-facing host that matches no register record and no known host is a High finding. It runs from the **private** repo that runs the register roll-up, because the results map what the controls miss: copy [`docs/examples/easm-scan.yml`](docs/examples/easm-scan.yml) (scan job with a read-only token on a runner with a fixed egress IP; publish job for the `easm-latest` release, finding issues and the quarterly attestation issue) and [`docs/examples/easm-scope.json`](docs/examples/easm-scope.json). Scope, runner, stages and findings: [`docs/easm.md`](docs/easm.md).
### Public repo

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'
permissions:
  contents: read
jobs:
  actionlint:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: step-security/harden-runner@<SHA>
        with: { egress-policy: audit }
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/github-actionlint@<SHA>

  zizmor:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: step-security/harden-runner@<SHA>
        with: { egress-policy: audit }
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/zizmor@<SHA>

  scorecard:  # public repos only — checks degrade on private repos
    runs-on: ubuntu-latest
    if: github.ref == 'refs/heads/main'
    permissions: { contents: read, actions: read, security-events: write }
    steps:
      - uses: step-security/harden-runner@<SHA>
        with: { egress-policy: audit }
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/scorecard@<SHA>

  dependency-review:
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: step-security/harden-runner@<SHA>
        with: { egress-policy: audit }
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/dependency-review@<SHA>
```

### Private repo

Same structure — drop `harden-runner` from every job and drop the `scorecard` job entirely:

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'  # weekly zizmor run catches new advisories on pinned actions
permissions:
  contents: read
jobs:
  actionlint:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      # harden-runner omitted — sends egress telemetry to StepSecurity (third party)
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/github-actionlint@<SHA>

  zizmor:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    # security-events: write requires GitHub Advanced Security on private repos
    steps:
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/zizmor@<SHA>

  # scorecard omitted — most checks require public repo visibility

  dependency-review:
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: actions/checkout@<SHA>
        with: { persist-credentials: false }
      - uses: sparkgeo/github-actions/.github/actions/dependency-review@<SHA>
```

See [docs/approved-actions.md](docs/approved-actions.md) for full data handling and telemetry details.

## Dependency management

Two tools, no overlapping version updates. Dependabot owns the `github-actions` ecosystem in every repo: it keeps SHA pins in workflows and composite actions current, with one PR per action update after a 7-day cooldown ([docs/dependabot.md](docs/dependabot.md)). The central Renovate runner ([#86](https://github.com/sparkgeo/github-actions/issues/86)) owns every other ecosystem: application packages, Terraform providers and modules, Helm and Kustomize references, Docker base image digests. Dependabot alerts and security updates should be on for every repo, but they do not cover SHA-pinned actions; zizmor's `known-vulnerable-actions` audit does, when it runs on a weekly schedule and code scanning is available (public repo or GitHub Advanced Security); see [docs/dependabot.md](docs/dependabot.md#security-updates-and-alerts).

## Security

This repo is part of the Sparkgeo GitHub Actions security programme. The pillars are:

| Pillar | Issue | Summary |
|---|---|---|
| Workflow authoring standards | #25 | SHA pinning policy; `actionlint`/`zizmor` gate |
| Supply chain hardening | #26 | Org allowlist; dependency locking; [approved actions](docs/approved-actions.md) |
| OIDC & secret federation | #27 | No static credentials; OIDC for cloud auth; environment-scoped secrets |
| Runner egress control | #28 | `harden-runner` audit → block; self-hosted runner isolation policy |
| Enterprise governance & observability | #29 | Org rulesets; OpenSSF Scorecard; audit log → SIEM |
| Data classification & DLP | #96 | Four-tier [data classification policy](docs/data-classification.md); PII recognizers and blocking derived from the repository's tier; `.pii-allowlist.yml` with second-reviewer rule |
| EU Cyber Resilience Act | #235 | Applicability test, obligation-to-workflow map and reporting clocks for products shipped to the EU: [docs/cra.md](docs/cra.md) |

Findings from the scan gates map to the SLA table in [CONTRIBUTING.md § Findings and SLAs](CONTRIBUTING.md#findings-and-slas). Track them, and any exception request ([template](docs/templates/security-exception.yml)), in a private repo, never in a public issue; the label set and monthly review queries are in [`docs/findings-labels.md`](docs/findings-labels.md). Validation runs that prove a control still works, and the signals that owe one, are in [`docs/validation.md`](docs/validation.md).

To report a security vulnerability, use the [Security Advisory](../../security/advisories/new) process — do not open a public issue.
