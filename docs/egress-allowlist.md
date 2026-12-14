# Runner egress allowlist

Jobs in `ci.yml` run [`step-security/harden-runner`](https://github.com/step-security/harden-runner).
The jobs in the per-job table below run with `egress-policy: block`: outbound
connections succeed only to the hosts listed for that job, and everything else
is dropped. Every other harden-runner step in `ci.yml` is still in
`egress-policy: audit` (see [Rollout](#rollout)). This is SecOps plan Step 35
(runner egress control), issue #83.

The lists were first derived from the `domain resolved:` lines of four green
`main` runs (2026-10-07), then corrected by reading each job's composite
action. They have not yet run with the agent enforcing them (see the next
paragraph); the first CI run with the agent installed is the test. They are the
source of truth: `ci.yml` must match this file, and both change in one PR.

**Block mode needs the agent.** On Blacksmith runners harden-runner installs its
agent only when StepSecurity reports TLS inspection enabled for the
organization. When it is off, the step logs "Bravo agent installation skipped"
and nothing is blocked, while the job still passes. The Actionlint job therefore
runs `Egress outside the allowlist is blocked`, which fails if `example.com` is
reachable or `github.com` (allowed) is not.

**Rolling back.** If block mode breaks a job, set that job's `egress-policy` back
to `audit` in one PR (leave `allowed-endpoints` in place), then fix the list. If
the agent is turned off for the organization, the Actionlint check goes red on
every PR until it is back or the check is removed.

## Hosts allowed implicitly

The harden-runner agent ([`agent.go`](https://github.com/step-security/agent/blob/main/agent.go),
`addImplicitEndpoints`) always allows the GitHub Actions infrastructure, so these
are never listed per job:

| Host | Purpose |
|---|---|
| `*.actions.githubusercontent.com` | Actions runtime, action downloads, artefacts |
| `codeload.github.com` | action and release tarballs |
| `actions-results-receiver-production.githubapp.com`, `productionresultssa*.blob.core.windows.net` | job results and logs |
| GitHub meta-API `actions` domains | fetched at agent start |
| `agent.api.stepsecurity.io`, `prod.app-api.stepsecurity.io` | the agent itself (telemetry off when `disable-telemetry: true`) |

Action downloads happen at job setup, before the agent starts, and are not
subject to the policy.

## Per-job allowlist

All ports are 443.

| Job | Host | Needed by |
|---|---|---|
| Actionlint | `github.com`, `api.github.com` | checkout, reviewdog check annotations |
| | `ghcr.io`, `pkg-containers.githubusercontent.com` | reviewdog actionlint container image |
| TFLint | `github.com`, `release-assets.githubusercontent.com` | checksum-verified tflint binary and plugin releases |
| Kubeconform | `github.com`, `release-assets.githubusercontent.com` | checksum-verified kubeconform binary |
| | `raw.githubusercontent.com` | default Kubernetes JSON schema location |
| Pre-commit | `github.com` | hook repositories |
| | `pypi.org`, `files.pythonhosted.org` | `pre-commit` install and Python hook environments |
| | `proxy.golang.org`, `sum.golang.org`, `storage.googleapis.com` | Go-based hooks (actionlint, zizmor hook environments) |
| Gitleaks | `github.com`, `release-assets.githubusercontent.com` | checksum-verified gitleaks binary |
| Zizmor | `github.com`, `api.github.com` | checkout, SARIF upload |
| | `pypi.org`, `files.pythonhosted.org` | zizmor-action installs zizmor from PyPI (hash-pinned) |
| OpenSSF Scorecard | `github.com`, `api.github.com` | repository and branch-protection checks |
| | `api.deps.dev`, `api.osv.dev`, `www.bestpractices.dev`, `oss-fuzz-build-logs.storage.googleapis.com` | Scorecard checks (Vulnerabilities, Fuzzing, CII badge) |
| | `ghcr.io`, `pkg-containers.githubusercontent.com` | scorecard container image |
| Dependency Review | `github.com`, `api.github.com` | dependency graph comparison, PR comment |
| | `api.deps.dev`, `api.securityscorecards.dev` | source repository and OpenSSF Scorecard lookups for added dependencies |
| Terramate + OpenTofu Setup | `github.com`, `get.opentofu.org`, `release-assets.githubusercontent.com` | OpenTofu and Terramate installers |
| Storage Optimizer | `github.com` | checkout only |
| RoPA Check | `github.com`, `pypi.org`, `files.pythonhosted.org` | checkout, Python dependencies |
| Retention Check | `github.com`, `pypi.org`, `files.pythonhosted.org` | checkout, Python dependencies |
| Privacy Review Gate | `github.com` | checkout only |

### Deliberately not allowed

| Host | Job | Why |
|---|---|---|
| `analytics.terramate.io` | Terramate + OpenTofu Setup | Terramate usage analytics. Terramate turns it off only through config (`terramate.config.telemetry.enabled = false`), not an environment variable, so the call is blocked |
| `checkpoint-api.mineiros.io` | Terramate + OpenTofu Setup | version checkpoint used by Terramate and OpenTofu; disabled with `CHECKPOINT_DISABLE=1` |

### Kept in audit on purpose

| Job | Why |
|---|---|
| TruffleHog | Verifying a matched secret calls the issuing service's API (AWS, Slack, Stripe and hundreds more). Under block mode verification fails, so a live key would only warn instead of failing the job. |

## Rollout

The jobs above are the first stage: RoPA Check, Retention Check and Privacy
Review Gate were already in `block`, and #139 added ten more. The other
harden-runner steps in `ci.yml` stay in `audit` until each has an allowlist; #83 stays open until every
job is in `block` and CI has been green for a week.

Job logs no longer print the hosts a job resolved. Each harden-runner step logs
a link to its run on app.stepsecurity.io, where the "recommended policy" for
each job lists them; that page needs a StepSecurity login.

Reusable workflows run in the calling repository and keep their own
harden-runner settings; they are not covered here.

## Adding or changing a host

1. Run the job once with the new step. A blocked host makes the step that needs
   it fail; the job's StepSecurity insights page (linked from the harden-runner
   step log) lists the blocked and allowed hosts.
2. Add the host to the job's `allowed-endpoints` in `ci.yml` and to the table
   above with the step that needs it, in the same PR.
3. Prefer disabling a tool's telemetry over allowlisting its telemetry host.
4. Never allowlist a wildcard broader than the vendor's own domain.

## Self-hosted runners

CI runs on Blacksmith's hosted runners; Sparkgeo has no self-hosted runners today. If one is added:

- Ephemeral: one job per VM or container, destroyed afterwards.
- No workflow from a fork may run on it.
- No production credentials on the runner; cloud access via OIDC only.
- The StepSecurity agent (or the native GitHub egress firewall once GA) runs
  with the same per-job allowlists.
- Runner lives in an isolated account or project with no route to production.
