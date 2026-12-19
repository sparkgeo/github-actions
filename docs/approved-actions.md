# Approved Third-Party GitHub Actions

This document is the authoritative list of approved external actions for use across the Sparkgeo GitHub organisation. Any action not on this list requires a security review before use (see [Adding a new action](#adding-a-new-action)).

## Org-level allowlist policy

The GitHub organisation is configured to allow only:

- Actions created by GitHub (`github_owned_allowed: true`)
- Actions on the approved list below (`allowed_actions: selected`)
- Verified Marketplace creators are **not** automatically allowed (`verified_allowed: false`)

This is enforced at: **Org Settings → Actions → General → Allow selected actions**.

## Approved actions

| Action | Publisher | Current pinned version | Used in | Purpose | Review date |
|---|---|---|---|---|---|
| `useblacksmith/checkout` | Blacksmith | `75c49b6e` (v1.8.3) | every workflow (replaces `actions/checkout`) | Fork of `actions/checkout` that reuses a git mirror on a Blacksmith sticky disk. Receives `github.token` (checkout default) and keeps a copy of the repository on Blacksmith storage, evicted after 7 days unused. `lint-app.yml` sets `dissociate: true` so the MegaLinter container does not depend on the mirror | 2026-10-27 |
| `actions/download-artifact` | GitHub (org-owned) | `9000827c` (v8.0.2) | `sbom-generate.yml`, `sbom-scan.yml`, `vex.yml`, `build-provenance.yml`, `e2e-playwright.yml`, `verify-python.yml`, `verify-lean.yml`, `trivy-image`, `container-scan.yml`, `ci.yml`, `sast-scan.yml`, `fuzz.yml`, `anonymise-fixtures.yml`, `supplier-sbom.yml`, `dast-scheduled.yml`, `dast-strix.yml`, `e2e-ai-playwright.yml`, `cost-diff-tofu.yml` | Fetch the SBOM, VEX, release-file and verification brief artefacts, and image tarballs (release-attach jobs, grype scan, VEX, provenance, the verify-python report job, the fuzz report job, the redacted plans of the cost price job) | 2026-12-06 |
| `actions/upload-artifact` | GitHub (org-owned) | `cf430e03` (v7.0.2) | `scorecard`, `sbom-generate.yml`, `vex.yml`, `dr-check-tofu.yml`, `pytest`, `node-test`, `go-test`, `playwright`, `e2e-playwright.yml`, `cost-diff-tofu.yml`, `verify-map.yml`, `verify-python.yml`, `verify-lean.yml`, `dependency-reputation.yml`, `ci.yml`, `sast-scan.yml`, `load-test.yml`, `a11y-scan.yml`, `anonymise-fixtures.yml`, `supplier-sbom.yml`, `dast-baseline.yml`, `dast-api.yml`, `dast-scheduled.yml`, `garak-scan.yml`, `llm-redteam-pyrit.yml`, `dast-strix.yml`, `e2e-ai` | Upload SARIF, SBOM, VEX, DR check, test result, Infracost, verification map and verification brief files as retained artifacts | 2026-12-07 |
| `actions/dependency-review-action` | GitHub (org-owned) | `bbc44d14` (v5.0.1) | `dependency-review` | Block PRs with vulnerable/denied-license deps | 2026-12-07 |
| `github/codeql-action/upload-sarif` | GitHub (org-owned) | `915412ff` (v4.39.5); `6f2ac81f` (v4.39.0) in `osv-scanner`, `checkov` | `scorecard`, `zizmor`, `trufflehog`, `osv-scanner`, `checkov`, `grype`, `semgrep`, `lint-app.yml`, `serverless-scan.yml`, `trivy-image` (`container-scan.yml`), `pii-scan.yml`, `k8s-scan`, `verify-python.yml`, `govulncheck`, `guarddog`, `pipeline-posture` (`pipeline-posture.yml`; scope repo only), `nuclei` (`dast-nuclei.yml`, `dast-strix.yml`) | Upload SARIF to GitHub Security tab | 2026-05-21 |
| `github/codeql-action/init`, `github/codeql-action/analyze` | GitHub (org-owned) | `915412ff` (v4.39.5) | `sast-scan.yml`, `ci.yml` | CodeQL database build and query run; SARIF to Code Scanning | 2026-12-08 |
| `ossf/scorecard-action` | OpenSSF | `23f22cd4` (v2.6.0) | `scorecard` | OpenSSF Scorecard supply-chain checks | 2026-12-07 |
| `reviewdog/action-actionlint` | reviewdog | `ae857e78` (v1.84.1) | `github-actionlint` | Actionlint via reviewdog; posts workflow annotations | 2026-12-07 |
| `zizmorcore/zizmor-action` | zizmorcore | `1b4550e9` (v0.9.2) | `zizmor` | Zizmor static security analysis; uploads SARIF. From v0.7.0 it installs zizmor from a hash-pinned PyPI wheel instead of a container image | 2026-12-07 |
| `opentofu/setup-opentofu` | OpenTofu | `a1320f89` (v2.0.2) | `terramate-opentofu-setup`, `cost-diff-tofu.yml` | Install OpenTofu CLI; from v2.0.2 it verifies the download against the published SHA256SUMS | 2026-12-07 |
| `step-security/harden-runner` | StepSecurity | `a0aec960` (v2.24.0) | `ci.yml` (jobs not yet on `egress-filter`), `threat-feeds-mirror.yml`, `docs/examples/kev-trigger.yml` | Runner egress monitor in `egress-policy: audit`. On Blacksmith it runs only while StepSecurity TLS inspection is enabled for the org, which it was not when checked on 2026-12-18 (jobs log `TLS_NOT_ENABLED`), so it does nothing there. The block-mode jobs in [egress-allowlist.md](egress-allowlist.md) use the `egress-filter` action instead; the rest move to it in #306 | 2026-06-01 |
| `aws-actions/configure-aws-credentials` | AWS (Amazon) | `45666896` (v6.3.1) | `aws-oidc-auth` | Assume IAM role via GitHub OIDC; exchanges OIDC token for short-lived AWS credentials | 2026-12-07 |
| `google-github-actions/auth` | Google | `7c6bc770` (v3.0.0) | `gcp-oidc-auth` | Exchange the GitHub OIDC token for short-lived GCP credentials through Workload Identity Federation and service account impersonation. Writes a credentials file into the workspace and removes it in its post step. Apache-2.0, node24 | 2026-12-10 |
| `actions/attest` | GitHub (org-owned) | `1e69f48a` (v4.2.2) | `build-provenance.yml` | SLSA Build L3 provenance and SBOM attestations for files or image digests, signed keylessly via Sigstore. Replaces `attest-build-provenance` and the deprecated `attest-sbom`. No storage records (`create-storage-record: false`) | 2026-12-06 |
| `actions/setup-python` | GitHub (org-owned) | `6d4fd22b` (v7.1.0) | `pytest`, `verify-python.yml`, `semgrep`, `llm-redteam-pyrit.yml` | Python toolchain for the test gate, the hash-locked semgrep install and, when `python-version` is set, the verification rungs | 2026-12-07 |
| `actions/cache` | GitHub (org-owned) | `55cc8345` (v6.1.0) | `lint-iac.yml`, `pytest`, `playwright`, `threat-feeds` (`cache/restore`, `cache/save`), `dependency-reputation`, `verify-python.yml` (`cache/restore`, `cache/save`), `verify-lean.yml` (`cache/restore`, `cache/save`), `trivy-image` (`cache/restore`, `cache/save`), `k8s-scan` (`cache/restore`, `cache/save`), `fuzz.yml` (`cache` for cargo-fuzz, `cache/restore` and `cache/save` for the corpus), `eol-check`, `nuclei` (`dast-nuclei.yml`) | Cache tflint plugins and Python package downloads, keyed on config or lockfile hash; `dependency-reputation` carries deps.dev responses between runs (24-hour TTL in the script); `threat-feeds` caches the feed snapshot keyed on its `SHA256SUMS` and saves only after the checksum check passes; `verify-python.yml` keeps mutmut's `mutants/` keyed on working directory and the tool pins, restored on PRs and saved only from default-branch runs; `fuzz.yml` keeps the fuzz corpus (one entry per run, the latest restored) and the cargo-fuzz binary keyed on its version; `eol-check` keeps the last endoflife.date responses as a fallback when the API is down (new key each run, newest restored) | 2026-12-07 |
| `actions/setup-node` | GitHub (org-owned) | `8fccf151` (v7.2.0) | `node-test`, `playwright`, `a11y-scan.yml` (only with `build-command`), `e2e-ai` (the sweep) | Node toolchain and package-manager cache for the test gate | 2026-12-07 |
| `pnpm/action-setup` | pnpm | `ea17c68d` (v6.1.0) | `node-test`, `playwright` (only when `pnpm-lock.yaml` is present) | Install pnpm so `setup-node` can cache its store | 2026-12-07 |
| `actions/setup-go` | GitHub (org-owned) | `b7ad1dad` (v7.0.0) | `go-test`, `govulncheck` | Go toolchain and module/build cache for the test gate and the govulncheck install | 2026-12-07 |
| `actions/setup-java` | GitHub (org-owned) | `d1374f8a` (v6.3.0) | `tlaplus` (`verify-models.yml`) | Pinned Temurin JDK for TLC and Apalache | 2026-12-08 |
| `actions/create-github-app-token` | GitHub (org-owned) | `bcd2ba49` (v3.2.0) | `docs/examples/asset-register-rollup.yml`, `docs/examples/kev-trigger.yml` and `docs/examples/renovate/renovate.yml` (copied into a private repo) | Mints a short-lived installation token: for the read-only asset-register App (`contents: read`, `metadata: read`; nothing else in the roll-up can reach other repositories), and for the sparkgeo-renovate App (the grant in `docs/dependency-management.md`) | 2026-12-09 |
| `ghcr.io/oxsecurity/megalinter[-<flavor>]` (Docker image, not an action) | OX Security | tag `v9.6.0` (`MEGALINTER_VERSION` in `lint-app.yml`) | `lint-app.yml` | All-language lint/format gate; auto-detects languages, emits SARIF. Run with `docker run` so the `flavor` input selects the image and only one image is pulled; not in the dependency graph, so no licence exemption needed (AGPL-3.0, run in CI only, never redistributed) | 2026-06-10 |
| `ghcr.io/viperproject/gobra` (Docker image, not an action) | Viper project, ETH Zurich | `v26.02`, digest `sha256:d9dc17cdb3725818943a6224872628610e130c349e059ad393ef4f88878cca19` (`gobra-image` default in `.github/actions/gobra` and `verify-gobra.yml`) | `verify-gobra.yml` | Gobra deductive verifier for annotated Go packages (#129); run with `docker run` by digest, so the image cannot change under a tag. The digest is a single-platform linux/amd64 manifest (the runners are x64); bump it here and in both defaults together. Egress `ghcr.io`, `pkg-containers.githubusercontent.com`. MPL-2.0, run in CI only | 2026-12-08 |
| `ghcr.io/zaproxy/zaproxy` (Docker image, not an action) | ZAP (Checkmarx-sponsored OWASP project) | `stable` = 2.17.0, digest `sha256:7aaa659b0d43078febd82e29bad112285c370727e86ab8340444220e17d9f0d2` (`image` input) | `zap-baseline` composite (`dast-baseline.yml`, `ci.yml`), `zap-api` composite (`dast-api.yml`, `ci.yml`), `dast-scheduled.yml` (ZAP full and API scans) | Passive DAST baseline scan (`zap-baseline.py`) with `--network host`; pulled by digest, so a re-pushed tag cannot change it. Bump by resolving the new `stable` digest and re-recording the fixture report | 2026-12-09 |
| `falcosecurity/falco` (Docker image, not an action) | Falco (CNCF graduated project) | 0.45.0, digest `sha256:788f1129c542171813083d4afc61b16730a47dde8c23d9c39370acef996349b6` (`falco-image` input) | `sensor-rules-lint` composite (`falco-rules-lint.yml`, `falco-deploy.yml`, `ci.yml`) | `falco --validate` of custom rules after the default rules, with the rules directory mounted read-only; no kernel driver. Pulled by digest; bump with the Falco chart so rules are checked against the deployed Falco | 2026-12-10 |
| `docker.io/prowlercloud/prowler` (Docker image, not an action) | Prowler | `5.53.0`, digest `sha256:33c2e70cd610aa02d74df35f1db22f9e1f92d2a457599f01423e7ecd965a16dc` (`image` default in `.github/actions/prowler`) | `prowler` composite (`cspm-scan.yml`, `ci.yml`) | Cloud posture scan (#78), run with `docker run` by digest with the job's short-lived AWS credentials passed as environment variables and the output directory mounted. The official Prowler action is not used: its publisher is not on the org allowlist. Dependabot does not read the `image` default: bump the tag and digest together by hand, after the 7-day cooldown, and re-check the additions policy in docs/oidc-trust-policies.md. Egress `docker.io`, sts and the AWS endpoints of the scanned regions. Apache-2.0, run in CI only | 2026-12-10 |
| `renovatebot/github-action` | Renovate (Mend) | `f0f41e5f` (v46.3.8), renovate `44.161.1` | `docs/examples/renovate/renovate.yml` (run from a private repository; the `44.161.1-full` image by digest); the slim `44.161.1` image by digest in `ci.yml` (config validation) | Run self-hosted Renovate in the `ghcr.io/renovatebot/renovate` image (AGPL-3.0: run unmodified in CI and the private runner, never redistributed). Dependabot does not read `docs/examples/` or the `IMAGE` env value in `ci.yml`: bump the action, the `-full` digest and `IMAGE` together by hand, and the CI job fails if the two renovate versions differ | 2026-12-09 |
| `registry.gitlab.com/dalibo/postgresql_anonymizer` (Docker image, not an action) | Dalibo | `cedfa32f` (PostgreSQL 18.6, anon 3.2.3; `image` input of the `anonymise` composite) | `anonymise-fixtures.yml` | Static masking of a database dump; run with `docker run`; PostGIS and the matching PostgreSQL minor added from PGDG, then the container is taken off the network before the dump is mounted; PostgreSQL licence, run in CI only, never redistributed | 2026-10-15 |
| `public.ecr.aws/privado/privado` (Docker image, not an action) | Privado Inc | `sha256:349fdd5a01c01acb4b17c9db0df782c8ad2fb4d87b5940247720fc3cac8e7f15` (privado-core 1.1.175, image built 2024-11-04, linux/amd64 only; `image` input of the `privado` composite; bump by hand, Dependabot does not read input defaults) | `pii-dataflow.yml` | Personal-data flow map; run with `docker run` offline, `--skip-upload`, `--network none`, nothing leaves the runner; not in the dependency graph (LGPL-3.0 tooling, run in CI only, never redistributed) | 2026-10-15 |

## Data handling and third-party telemetry

### step-security/harden-runner

`harden-runner` sends network egress telemetry to StepSecurity's platform (app.stepsecurity.io). This is the mechanism that powers the dashboard — it is not a side effect.

**Data sent to StepSecurity:**
- Repository name and organisation
- Workflow run ID, job name, step name
- Outbound connection metadata: destination hostname/IP, port, process name, timestamp

**Data NOT sent:** secrets, environment variables, source code, file contents.

**Implications by repo visibility:**

| Repo type | Risk | Recommendation |
|---|---|---|
| Public | Low — repo name/structure already public | Acceptable; use `egress-policy: audit` to build endpoint allowlist |
| Private | Medium — org name + CI topology exposed to StepSecurity | Review [StepSecurity privacy policy](https://www.stepsecurity.io/privacy) and data processing terms before adopting; if org policy prohibits third-party CI telemetry, omit this action |

There is no mode that suppresses telemetry while keeping the dashboard — if data leaving GitHub is unacceptable, remove `harden-runner` entirely and enforce egress via network-level controls instead.

### Decision: AI review actions (#181)

`anthropics/claude-code-security-review` and `qodo-ai/pr-agent` are not added to the allowlist. `sast-llm-review.yml` calls the Anthropic Messages API from a Python standard-library script in `.github/actions/llm-review/`, so no third-party code runs with the model key, and the write token reaches only the org-approved `useblacksmith/checkout` and `actions/download-artifact` steps of the posting job. pr-agent (any model through LiteLLM) is deferred until the Step 26 model gateway exists. Revisit if the review needs features the script lacks.

### Decision: private repo usage

For private repos, the recommendation is to **omit `harden-runner` entirely** from consuming workflows. There is no configuration option that suppresses telemetry while keeping monitoring — the two are inseparable.

Alternatives for private repos that need egress control:

- **GitHub Enterprise Cloud (GHEC) Actions network configurations** — network-layer egress control; data stays within GitHub/Azure infrastructure; requires a GHEC subscription (approximately $21/user/month).
- **Self-hosted runners with firewall rules** — egress data stays in your own infrastructure; trades StepSecurity dependency for additional ops overhead managing the runner fleet.
- **StepSecurity Enterprise (self-hosted backend)** — licensed product where the runner agent connects to your own server rather than app.stepsecurity.io; eliminates third-party data sharing but requires procuring and operating the backend.

For static pre-run security analysis on private repos, **zizmor + actionlint** (already included in this repo) provide workflow security coverage without any outbound egress, and should be considered sufficient for the static analysis layer.

## Pinned binary tooling (non-action dependencies)

These are not GitHub Actions (no `uses:` reference) so the org allowlist does not apply, but they execute in CI and are tracked here for the same supply-chain reasons.

| Tool | Used in | Pinned version | How it is installed | Review date |
|---|---|---|---|---|
| `field-cage` | `egress-filter` action (`ci.yml` egress-filter jobs) | `v0.1.7` | Linux amd64 or arm64 binary downloaded from the GitHub release and **verified against a sha256 recorded in the action** (`lib.js`). The `Egress Filter (pin)` CI job checks those values against the release's `checksums.txt` after verifying its cosign signature (identity: the project's `release.yml` at the tag). Runs as root for the whole job (eBPF). Single maintainer, MIT; chosen in #306 because Bullfrog does not start on Blacksmith | 2026-12-18 |
| `nuclei` and `nuclei-templates` | `nuclei` composite action, `dast-nuclei.yml`, `dast-scheduled.yml` | `v3.11.1`, templates `v10.5.4` | Linux amd64 or arm64 binary from the GitHub release, and the templates tag archive, each **verified against a SHA-256 recorded in the composite** (`version-sha256`, `templates-sha256` for other versions) before use; templates are cached by version, so a scan never loads unpinned templates. Update checks are off (`-duc`) and interactsh callbacks are off by default. MIT | 2026-12-09 |
| `infracost` | `infracost` composite action, `cost-diff-tofu.yml` | `v0.10.54` | linux amd64 or arm64 binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version) on every call (never reused from an earlier step, since PR code runs between calls). The `infracost/actions` setup Action is avoided to keep the supply chain to one checksum-verified download; update checks and Infracost Cloud uploads are disabled. | 2026-12-07 |
| `steampipe` | `steampipe` composite action, `docs/examples/asset-drift.yml` | `v2.4.7`, plugin `aws@1.34.0` | Linux x64 or arm64 binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksums.txt, before use. Plugins are pinned to an exact version and their OCI manifest digest is checked (recorded in the composite, or `plugin-digests` for another plugin) before any plugin runs; they run during the query with the job's AWS credentials; the drift role is read-only and limited to `tag:Get*`. The `turbot/steampipe-action-setup` Action is avoided to keep the supply chain to one checksum-verified download. Update checks and telemetry are disabled. | 2026-12-07 |
| `k6` | `k6` composite action, `load-test.yml` | `v2.4.0` | Linux x64 binary downloaded from the GitHub release and **verified against a sha256 recorded in the action** (taken from the release's checksums file), so a replaced release fails. The `grafana/setup-k6-action` and `grafana/run-k6-action` Actions are avoided to keep the supply chain to one checksum-verified download; usage reporting is disabled. | 2026-10-12 |
| `gitleaks` | `gitleaks` composite action, `secrets-precommit.yml`, `.pre-commit-config.yaml` | `v8.30.1` (`83d9cd68`) | Binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. The `gitleaks/gitleaks-action` Action is deliberately avoided — it requires a paid `GITLEAKS_LICENSE` for organisation accounts. | 2026-06-10 |
| `trufflehog` | `trufflehog` composite action, `secrets-scan.yml` | `v3.95.5` | Binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. The `trufflesecurity/trufflehog` Action is avoided to keep the supply chain to a single checksum-verified download; findings are converted to SARIF in-action with `jq`. | 2026-06-10 |
| `pre-commit` | `pre-commit` composite action, `lint-precommit.yml` | `4.6.0` | Run via `pipx run --spec pre-commit==4.6.0` (pipx is preinstalled on GitHub runners) — pinned version, ephemeral env, no PATH write. Hook versions themselves are pinned (to commit SHAs) in each consuming repo's `.pre-commit-config.yaml`. | 2026-06-10 |
| `@axe-core/cli` | `axe` composite action, `a11y-scan.yml` | `4.13.0` (axe-core 4.13.0) | `npm ci --ignore-scripts` from the composite's committed `package-lock.json` (integrity hashes for all 90 packages) into a temp prefix, then the local `axe` binary. Install scripts stay off, so chromedriver's `install.js` never runs; axe drives the runner image's own ChromeDriver (`CHROMEWEBDRIVER`). Renovate (#86) owns the npm bump. | 2026-12-08 |
| `aws-cdk` (CLI) | `cdk-nag` composite action, `dr-check-cdk.yml`, `cost-diff-cdk.yml` (`infracost/synth.sh`) | `2.1145.0` (`cdk-version` input) | `npx --yes aws-cdk@<v> synth`: an exact version from the npm registry (npm checks the tarball against the registry's integrity hash), not a committed lockfile. The app's own dependencies, cdk-nag included, come from the consuming repo's lockfile. | 2026-12-09 |
| `atheris` | `fuzz.yml`, `fuzz` composite tests, `ci.yml` | `3.1.0` | `pip install --require-hashes --no-deps -r .github/actions/fuzz/requirements.txt` (sha256 of all three wheels, cp312 to cp314 manylinux x86_64; no sdist exists and atheris has no runtime dependencies). Bumps from the central Renovate runner (#86) | 2026-12-09 |
| `cargo-fuzz` | `fuzz.yml` (rust runtime) | `0.13.2` (`cargo-fuzz-version` input) | `cargo install cargo-fuzz --version <v> --locked`, cached by version; the nightly toolchain it needs floats | 2026-12-09 |
| `tflint` | `tflint` composite action, `lint-iac.yml` | `v0.63.1` | Binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. The `terraform-linters/setup-tflint` Action is avoided to keep the supply chain to a single checksum-verified download. Plugin rule sets are pinned in each consuming repo's `.tflint.hcl`. | 2026-06-23 |
| `stratus-red-team` | `stratus` composite scripts, `stratus-red-team.yml` | `v2.38.2` | Linux x64 or arm64 binary downloaded from the GitHub release and **verified against a SHA-256 recorded in `install.sh`**, not the release's own checksums.txt, before use. Warm-up downloads Terraform from releases.hashicorp.com through hc-install. Runs only against the accounts in `allowed-account-ids`. Apache-2.0 | 2026-12-10 |
| `kubeconform` | `kubeconform` composite action, `lint-helm.yml`, `sensor-rules-lint` composite (`falco-rules-lint.yml`, `falco-deploy.yml`; keep the two installs in step) | `v0.8.0` | Binary (amd64 or arm64 from `RUNNER_ARCH`) downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` / `kubeconform-sha256` for another version), not the release's own checksum file before use. helm and kustomize are preinstalled on GitHub-hosted runners. | 2026-12-10 |
| Falco Helm chart | `runtime-sensor` composite (`falco-deploy.yml`, `ci.yml`) | `9.2.0` (`falco-chart-version`), SHA-256 `5e0699e6…` (`falco-chart-sha256`) | `.tgz` from the falcosecurity/charts GitHub release, **checked against the pinned SHA-256** before `helm upgrade`. The images it deploys are pinned by digest: `pins()` in `deploy.sh` for this chart version, or `extra-values` for another; the install refuses any image a tag can move. Bumped by hand with the `falco-image` lint pin. | 2026-12-10 |
| Tetragon Helm chart | `runtime-sensor` composite (`falco-deploy.yml` with `sensor: tetragon`, `ci.yml`) | `1.7.1` (`tetragon-chart-version`), SHA-256 `79ec0f7d…` (`tetragon-chart-sha256`) | `.tgz` from helm.cilium.io, **checked against the pinned SHA-256** before `helm upgrade`. Its images (tetragon, operator, export, rthooks) are pinned by digest in `pins()` in `deploy.sh`; the install refuses any image a tag can move. The vendored TracingPolicy schemas in `policies/tetragon/schemas` come from this version's CRDs: regenerate them with the chart. Bumped by hand. | 2026-12-10 |
| `conftest` | `k8s-policy` composite action, `k8s-policy.yml` | `v0.71.1` | Binary downloaded from the GitHub release (x86_64 or arm64 by `RUNNER_ARCH`) and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. Evaluates the bundled Rego in `.github/actions/k8s-policy/policies`; no network access at evaluation time. | 2026-12-07 |
| `osv-scanner` | `osv-scanner` composite action, `dep-scan-app.yml` | `v2.4.0` | Binary downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. Queries `osv.dev` / `deps.dev` at scan time — sends package names, versions, and file hashes (no source code). The composite has no offline mode; a repository that cannot send this metadata should not use this gate. | 2026-07-16 |
| `checkov` | `checkov` composite action, `iac-scan.yml`, `dr-check-tofu.yml`, `serverless-scan.yml` | `3.3.25` | Binary (`checkov_linux_X86_64.zip`) downloaded from the GitHub release and **verified against a sha256 recorded in the action** (the project publishes no checksum file). x86_64 only. Scans locally: no Prisma Cloud API key, `--skip-download` (no Prisma Cloud guide lookup, so no guide links in results) and `CKV_SKIP_PACKAGE_UPDATE_CHECK` (no PyPI version check). No telemetry. | 2026-12-06 |
| `syft` | `syft` composite action, `supplier-sbom` composite action (`supplier-sbom.yml`), `sbom-generate.yml`, `ci.yml` | `v1.54.1` | Binary (amd64 or arm64 from `RUNNER_ARCH`) downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` / `syft-sha256` for another version), not the release's own checksum file before use. `SYFT_CHECK_FOR_APP_UPDATE=false`: no update check. Image targets are pulled from their registry. | 2026-12-06 |
| `grype` | `grype` composite action, `sbom-scan.yml`, `ci.yml` | `v0.122.1` | Binary (amd64 or arm64 from `RUNNER_ARCH`) downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. `GRYPE_CHECK_FOR_APP_UPDATE=false`: no update check. Downloads the grype vulnerability database at scan time (sends no package data). | 2026-12-06 |
| `trivy` | `trivy` composite (`serverless-scan.yml`, `ci.yml`) and `trivy-image` composite (`container-scan.yml`, `ci.yml`) | `0.75.0` (`version` input; `trivy-version` in `serverless-scan.yml`) | Binary (`Linux-64bit`) downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256`), not the release's own checksum file: the 0.75.0 tarball's Sigstore bundle was checked against aquasecurity/trivy's release workflow when the hash was recorded. A different version needs its own `version-sha256`. Scans unpacked Lambda packages and layers (`trivy rootfs`); downloads the trivy vulnerability database from `mirror.gcr.io` or `ghcr.io` at scan time (sends no package data). | 2026-12-07 |
| `uv` | `pytest` composite action, `test-python.yml` (projects with `uv.lock`) | `0.12.23` (`uv-version` input) | Tarball (x86_64 or aarch64 from `RUNNER_ARCH`) downloaded from the GitHub release and **verified against SHA-256s recorded in the composite** (`uv-sha256`, `uv-sha256-arm64`). Dependabot does not see these inputs: bump the version and both hashes by hand. `uv sync --frozen` installs from the hash-locked `uv.lock`. | 2026-12-07 |
| `poetry` | `pytest` composite action, `test-python.yml` (projects with `poetry.lock`) | `2.5.1` (`poetry-version` input) | `pip install poetry==<version>` from PyPI, **by version only, no hash check**: a residual supply-chain risk. The project's own dependencies come from `poetry.lock`. The fallback `pytest` and `coverage` (added when a project does not declare them) are installed the same way. Projects that need every install hash-checked use `uv.lock` or `install-command`. Bump by hand. | 2026-12-07 |
| `vexctl` | `vex` composite action, `vex.yml`, `ci.yml` | `v0.4.4` | Binary (amd64 or arm64 from `RUNNER_ARCH`) downloaded from the GitHub release and **verified against a SHA-256 recorded in the composite** (`version-sha256` for another version), not the release's own checksum file before use. Runs offline: merges the committed statements, no network calls. | 2026-12-06 |
| `cyclonedx-python-lib`, `cve-bin-tool` | `supplier-sbom` composite action (`supplier-sbom.yml`), `ci.yml` | `11.12.0`, `3.4` | `pip install --require-hashes --no-deps` from `.github/actions/supplier-sbom/requirements.txt` (cyclonedx-python-lib with json-validation, wheels only) or `requirements-generate.txt` (adds cve-bin-tool for generate mode, without gsutil, which only online OSV updates use), wheels only (`--only-binary=:all:`). Not updated by Dependabot: regenerate with `uv pip compile --generate-hashes`. cve-bin-tool is GPL-3.0, run in CI only and never redistributed | 2026-12-09 |
| `garak`, `torch` (CPU) | `garak` composite action (`garak-scan.yml`, `ci.yml`) | `0.18.0`, `2.15.0+cpu` | `pip install --require-hashes --no-deps` from `.github/actions/garak/requirements.txt` (178 packages, every one pinned and hashed), wheels only except langdetect 1.0.9 and ecoji 0.1.1 (sdists, built with pip's isolated build environment, whose setuptools is not hash-checked). torch comes from the PyTorch CPU index (`--extra-index-url`); the hashes stop either index substituting a package. Not updated by Dependabot: regenerate with `uv pip compile` as the file header says | 2026-12-11 |

When bumping a version, update it in all locations listed above. For a downloaded binary, record the new hashes as in [Bumping a pinned tool](../CONTRIBUTING.md#bumping-a-pinned-tool).

## Security review criteria

Before approving a new action, verify all of the following:

```
[ ] Publisher is the canonical owner of the project (not a fork or impersonator)
[ ] Action is actively maintained — last commit within 12 months, issues responded to
[ ] Source code is publicly auditable — action.yml does not pull opaque binaries without checksum
[ ] Minimum required permissions — does not request write access it does not need
[ ] No outbound network calls to non-registry endpoints (check action source for curl/wget)
[ ] Pin to a commit SHA, not a mutable tag — confirm SHA matches the intended tag
[ ] Add SHA and version to this table; add publisher pattern to org allowlist if new publisher
```

## Adding a new action

1. Open a PR adding the action to a composite action or workflow.
2. Complete the security review checklist above.
3. Add a row to the table above with the pinned SHA, version, and review date.
4. If the publisher is new, add the publisher pattern to the org allowlist via:
   ```bash
   # Append to selected_actions_allowed in org Actions permissions
   gh api --method PUT orgs/sparkgeo/actions/permissions/selected-actions \
     --input - <<'EOF'
   {
     "github_owned_allowed": true,
     "verified_allowed": false,
     "patterns_allowed": [
       "ossf/*", "reviewdog/*", "zizmorcore/*", "opentofu/*", "terramate-io/*", "step-security/*", "aws-actions/*", "google-github-actions/*", "pnpm/*", "oxsecurity/*", "useblacksmith/*",
       "<new-publisher>/*"
     ]
   }
   EOF
   ```
5. CODEOWNERS enforces that `.github/` changes require `@sparkgeo/security-team` review.

## SHA update policy

Dependabot owns `github-actions` updates (issue #87, [docs/dependabot.md](dependabot.md)); Renovate (#86) owns the other managers and pins Docker digests; it does not update actions. When a new version of an approved action is released, Dependabot opens a PR after a 7-day cooldown that updates both the SHA and the inline version comment. Do not update SHAs manually — let Dependabot handle it. The only exception is an emergency security patch: update immediately, then update this table's review date.

## Org allowlist patterns (current)

```
ossf/*
reviewdog/*
zizmorcore/*
opentofu/*
terramate-io/*
step-security/*
aws-actions/*
google-github-actions/*
pnpm/*
oxsecurity/*
useblacksmith/*
renovatebot/github-action@*
```

GitHub-owned actions (`actions/*`, `github/*`) are covered by `github_owned_allowed: true` and do not need explicit patterns.
