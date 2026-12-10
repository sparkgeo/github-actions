# Dependency management

SecOps plan Steps 3 and 7 (issues #86 and #87): every dependency is updated by a bot through a reviewed pull request, immutable references are pinned, and Renovate does not open a PR for a freshly published version until it has sat in the registry for a few days. Installs outside those PRs (lock-file maintenance, a developer's `npm install`) need the package manager's own cooldown, below.

## Who updates what

| Ecosystem | Bot | Configured by |
|---|---|---|
| `github-actions` (workflow and action pins) | Dependabot (#87): free on every plan, no infrastructure | `.github/dependabot.yml` in each repository |
| npm, Python (pep621, requirements, pip-compile, poetry), Go modules, Cargo, Terraform providers and modules, Helm charts and values, Kustomize images, Dockerfile and Compose base images, pre-commit hooks | Renovate (#86): one central runner, `autodiscover` over the org | `renovate.json` in each repository extending the shared preset |

The two never update the same reference, so there are no duplicate PRs: the preset turns off the `action` and `workflow` dependencies of Renovate's `github-actions` manager and keeps its images in `container:`, `services:` and `docker://` references, which Dependabot does not update ([dependabot.md](dependabot.md)).

## Opting a repository in

Add `renovate.json` at the root:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["github>sparkgeo/github-actions"]
}
```

That is all. The central runner (three times a day, from a private repository: see below) finds the repository, reads the preset ([`default.json`](../default.json)) and opens PRs. A repository without `renovate.json` is skipped (`requireConfig: required`, no onboarding PR). The `sparkgeo-renovate` GitHub App must be installed on the repository (org-wide install covers new repositories).

The preset is read from `main` of this repository, so a merged change to `default.json` reaches every opted-in repository on the next run; `default.json` is owned by the security team in CODEOWNERS. A repository that needs to hold a known state can extend a commit instead: `github>sparkgeo/github-actions#<sha>`.

What the preset sets:

| Setting | Value | Why |
|---|---|---|
| `minimumReleaseAge` | `5 days`, with `internalChecksFilter: strict` | The compromised-package window is the first days after publish; Renovate waits for a version old enough instead of opening on the newest one |
| `vulnerabilityAlerts` / `osvVulnerabilityAlerts` | enabled, `minimumReleaseAge: null`, label `security` | A security fix bypasses the cooldown; the weekly review reads it |
| `pinDigests` for `docker` | on | Base images by digest, not tag (immutable references) |
| minor and patch | grouped into one PR | Shorter review queue |
| `lockFileMaintenance` | off | Renovate applies no cooldown to it, so it would pull transitive releases published minutes ago. A repository that sets its package manager's cooldown (below) can turn it on: `"lockFileMaintenance": {"enabled": true, "schedule": ["before 6am on monday"]}` |
| `schedule` | weekdays 00:00 to 06:00 America/Vancouver | PRs wait in the morning, not mid-afternoon |

The cooldown needs a release timestamp, and some sources have none: images outside Docker Hub (GHCR, ECR, Quay) and pre-commit hooks resolved from git tags. Renovate's default `minimumReleaseAgeBehaviour: timestamp-required` holds those updates back instead of skipping the check, so they never open on their own. A repository that relies on one adds a package rule for it, after deciding the source is trusted:

```json
{
  "packageRules": [
    {"matchPackageNames": ["ghcr.io/example/image"], "minimumReleaseAgeBehaviour": "timestamp-optional"}
  ]
}
```

Per-repository overrides go in the same `renovate.json`. Policy allows the cooldown between 3 and 7 days; the preset cannot enforce a floor, so a lower value or `null` in a repository's `renovate.json` is a review finding (CODEOWNERS on that file is the repository's control):

```json
{
  "extends": ["github>sparkgeo/github-actions"],
  "minimumReleaseAge": "7 days"
}
```

## The cooldown in the package manager

Renovate's cooldown applies to the PRs it opens. Lock-file maintenance, pins and rollbacks get no cooldown check from Renovate, and a developer running `npm install` locally is outside Renovate altogether. The package manager enforces the same window at install time:

| Manager | Setting | 5 days |
|---|---|---|
| pnpm | `minimumReleaseAge` in `pnpm-workspace.yaml` (minutes) | `minimumReleaseAge: 7200` |
| npm (11.x) | `min-release-age` in `.npmrc` (days) | `min-release-age=5` |
| uv | `exclude-newer` under `[tool.uv]` in `pyproject.toml` (duration or RFC 3339 timestamp) | `exclude-newer = "5 days"` |
| Dependabot (`github-actions`) | `cooldown.default-days` in `.github/dependabot.yml` | `default-days: 7` in this organisation (#87), inside the 3-to-7-day range |

Each has an exclusion list for a security fix that must land early (`minimumReleaseAgeExclude`; npm 12's `min-release-age-exclude`, while on npm 11 a run with `--min-release-age=0` is the way round; `exclude-newer-package = { name = false }`); use it per package and say why in the commit.

## Proxy registry

SecOps plan Step 3 Advanced (issue #231): every build pulls through one internal proxy, the public registries are blocked at the build network, and a package found malicious is quarantined once for every project. The proxy is platform infrastructure, not something this repository runs; this repository makes its reusable workflows pull through it.

| Ecosystem | Proxy (one of) | Org variable | Client setting written by `registry-config` |
|---|---|---|---|
| npm (npm, pnpm) | Nexus Repository CE (npm proxy repo) or Verdaccio | `REGISTRY_NPM_URL` | `registry=` in `~/.npmrc`; npm rewrites `registry.npmjs.org` URLs in `package-lock.json` to it. A project `.npmrc`, or `actions/setup-node` with `registry-url`, takes precedence; yarn 1 keeps the URLs in `yarn.lock` |
| PyPI (pip, uv) | Nexus CE (PyPI proxy repo) or devpi | `REGISTRY_PYPI_URL` (the simple index, ending `/simple/` or `/+simple/`) | `index-url` in `pip.conf`; default `[[index]]` in `uv.toml`. An existing `uv.toml` the composite did not write is left alone (set its index by hand); `configured` then says `pip`, not `pypi` |
| Go modules | Nexus CE (Go proxy repo) or Athens | `REGISTRY_GO_URL` | `GOPROXY` in the go env file, no `direct` fallback; checksums still verified, through the proxy's `/sumdb/` when it serves one, else directly against `sum.golang.org` (block that host to force the proxy) |
| Docker Hub images | Nexus CE (Docker proxy repo) or `registry:2` as a pull-through cache | `REGISTRY_DOCKER_MIRROR` | `registry-mirrors` in `/etc/docker/daemon.json` (dockerd restarted; skipped with a warning when containers already run). Best effort: dockerd falls back to Docker Hub when the mirror fails |
| Hugging Face models (Step 26) | the proxy or the model gateway | `REGISTRY_HF_URL` | returned as the `hf-endpoint` output; the step that pulls models sets `HF_ENDPOINT` from it |

Every URL must be https (plain http is accepted only for localhost) and must not carry credentials; the composite fails the step otherwise. Nexus CE (EPL) covers all four package ecosystems in one place within its usage limits; Verdaccio, devpi and Athens are the single-ecosystem alternatives. All variables are empty by default, so nothing changes until a proxy exists.

**Workflows that call it.** `lint-precommit.yml` today (a caller opts out with `registry-proxy: false`; an `actions-ref` older than the composite skips the step; Linux runners only) (pre-commit hook environments install from npm, PyPI and Go). Every new reusable workflow that installs packages calls it first; the test, verify, dependency-scan and model-scan workflows in open pull requests add the step when they merge.

**Blocking the bypass.** With `harden-runner` in block mode (#83), a repository that opts in drops `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `proxy.golang.org`, `sum.golang.org` and the Docker Hub hosts from its job's `allowed-endpoints`, so a client that ignores the proxy fails the build instead of passing quietly. `lint-precommit.yml` does not run `harden-runner` (see its header), so there the proxy is advisory: a hook that ignores user-level config, a lockfile URL on another host, or a Docker pull the mirror fails reaches the public registry unblocked. The `registry-config` CI job proves the client side: with Verdaccio and pypiserver running on the runner and the public registries blackholed, `npm ci` of a lockfile pointing at `registry.npmjs.org` and `pip install` both succeed through the proxies.

**At the proxy.**

- Quarantine: a GuardDog finding (#229) or an OpenSSF `MAL-*` advisory on a package gets that name and version blocked in the proxy (Nexus: a routing rule or a deleted component plus a block rule; Verdaccio: a `packages` entry with no `access`), so every repository stops pulling it at once.
- Cooldown: the five-day release cooldown moves to the proxy (Nexus routing rules on publish date, a Verdaccio uplink filter plugin) instead of each repository's `minimumReleaseAge`; keep the per-repository settings above until the proxy enforces it.
- Credentials: when the proxy needs them, store them as org secrets (or use OIDC where the proxy supports it) and add them to the same files; not built yet because no proxy has been chosen.
- Renovate looks up versions on its own: point its `registryUrls` at the proxy in the shared preset once the proxy exists.

## Running the central runner

The runner lives in a private repository, not here: autodiscovery covers every repository the App is installed on, private ones included, and Renovate's log names each repository and its outdated dependencies, while this repository's run logs are public. Copy [`examples/renovate/renovate.yml`](examples/renovate/renovate.yml) to `.github/workflows/renovate.yml` and [`examples/renovate/renovate-global.json`](examples/renovate/renovate-global.json) to `.github/renovate-global.json` in that private repository.

The example runs the `-full` Renovate image, pinned by digest, with `binarySource: global`: the package-manager tools Renovate needs to update lock files are in the image, and nothing is downloaded at run time. The cost is one tool version per ecosystem, usually the latest; a repository whose lock file needs an older tool gets that PR regenerated with the newer one, and its own CI catches the difference.

- Scheduled three times a day (08:00, 10:00 and 12:00 UTC, inside the preset's early-morning Vancouver window), every day so security fixes do not wait a weekend; a scheduled run that fails opens or updates one issue in the runner repository; `workflow_dispatch` takes `dry-run` (`extract`, `lookup` or `full`: nothing is written), `repositories` (run on named repositories instead of autodiscovery) and `log-level`.
- Setup once per org (admin): create the `sparkgeo-renovate` GitHub App with Contents, Pull requests, Issues and Workflows read and write and Metadata read; install it only on the repositories that opt in ("Only select repositories"), because the token the runner mints reaches every repository the App is installed on, and the `repositories` dispatch input is limited by that installation, not by `autodiscoverFilter`; store the App id as the variable `RENOVATE_APP_ID` and the private key as the secret `RENOVATE_APP_PRIVATE_KEY`, scoped to the private runner repository; add `renovatebot/github-action@*` to the org actions allowlist ([`approved-actions.md`](approved-actions.md)).
- This repository's CI validates the preset and the example global config with `renovate-config-validator` from the slim renovate image at the runner's version (both pinned by digest) on every change, checks that an unknown option fails, asserts the cooldown policy values in `default.json`, runs zizmor on the example runner, and fails if the example runner's renovate version differs from the validator's.
