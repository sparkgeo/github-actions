# Runner egress allowlist

The jobs in the per-job table below run the [`egress-filter`](../.github/actions/egress-filter/action.yml)
action (field-cage, eBPF) with `egress-policy: block`: outbound connections
succeed only to the hosts listed for that job, and everything else is refused.
The `Egress Filter` self-test jobs also run in `block`; their hosts are in
`ci.yml` next to the probes. The other `ci.yml` jobs still run
`step-security/harden-runner` in `egress-policy: audit`, which does nothing on
Blacksmith (see [Rollout](#rollout)).
This is SecOps plan Step 35 (runner egress control), issues #83 and #306.

The lists were first derived from the `domain resolved:` lines of four green
`main` runs (2026-10-07), then corrected by reading each job's composite
action and by the first CI runs under egress-filter. They are the source of
truth: `ci.yml` must match this file, and both change in one PR.

**The filter starts after checkout.** In this repository `egress-filter` is a
local action, so the checkout step runs before it, unfiltered. Every step after
it is filtered, including Docker containers. A host needed only by checkout is
therefore not listed. The Actionlint job runs `Egress outside the allowlist is
blocked`, which fails if `example.com` is reachable or `github.com` (allowed) is
not. In block mode the post step also fails the job if a step stopped the agent.

**Rolling back.** If block mode breaks a job, set that job's `egress-policy` back
to `audit` in one PR (leave `allowed-endpoints` in place), then fix the list. If
the agent cannot start at all (a runner image or kernel change), audit fails
too: remove the `egress-filter` step from the affected jobs instead.

**NTP is always refused.** The runner's clock service (`chronyd`, UDP 123) is
not allowed, and jobs do not need it. The job summary lists it, but the post
step's warning does not count it.

## Hosts allowed implicitly

`egress-filter` always allows these ([`lib.js`](../.github/actions/egress-filter/lib.js)),
so they are never listed per job:

| Host | Purpose |
|---|---|
| `*.actions.githubusercontent.com` | Actions runtime, artefacts, caches |
| `codeload.github.com` | action and release tarballs |
| `actions-results-receiver-production.githubapp.com`, the 140 `productionresultssa<N>.blob.core.windows.net` hosts in `api.github.com/meta` (`domains.actions`) | job results and logs; refresh the list with `gh api meta --jq '.domains.actions[]'` if a block-mode job is refused a new `productionresultssa<N>` host |
| `192.168.127.0/24`, `10.123.45.67` | Blacksmith host services: git mirror, Docker registry mirror, cache, logs |
| `172.17.0.0/16` to `172.31.0.0/16`, except a range holding a host address | Docker networks: containers and published ports |
| the runner's own addresses | steps that resolve the hostname and call it |

Action downloads happen at job setup, before the filter starts, and are not
subject to the policy. See the action's Limits: filtering is by IP, a step with
`sudo` can stop the agent, the Actions artifact, cache and results hosts are
open (a step can upload data through them), and DNS to the system resolvers is
open.

## Per-job allowlist

The ports in `ci.yml` are all 443, but `egress-filter` does not enforce ports:
a listed host is allowed on every port.

| Job | Host | Needed by |
|---|---|---|
| Actionlint | `github.com`, `api.github.com` | the proof step (`github.com`), reviewdog check annotations |
| | `ghcr.io`, `pkg-containers.githubusercontent.com` | reviewdog actionlint container image |
| TFLint | `github.com`, `release-assets.githubusercontent.com` | checksum-verified tflint binary and plugin releases |
| Kubeconform | `github.com`, `release-assets.githubusercontent.com` | checksum-verified kubeconform binary |
| | `raw.githubusercontent.com` | default Kubernetes JSON schema location |
| Pre-commit | `github.com` | hook repositories |
| | `pypi.org`, `files.pythonhosted.org` | `pre-commit` install and Python hook environments |
| | `proxy.golang.org`, `sum.golang.org`, `storage.googleapis.com` | Go-based hooks (actionlint, zizmor hook environments) |
| | `go.dev`, `dl.google.com` | Go toolchain download for Go hooks (`go.dev/dl` redirects to `dl.google.com`) |
| Gitleaks | `github.com`, `release-assets.githubusercontent.com` | checksum-verified gitleaks binary |
| Zizmor | `github.com`, `api.github.com` | SARIF upload |
| | `pypi.org`, `files.pythonhosted.org` | zizmor-action installs zizmor from PyPI (hash-pinned) |
| OpenSSF Scorecard | `github.com`, `api.github.com` | repository and branch-protection checks |
| | `api.deps.dev`, `api.osv.dev`, `www.bestpractices.dev`, `oss-fuzz-build-logs.storage.googleapis.com` | Scorecard checks (Vulnerabilities, Fuzzing, CII badge) |
| | `ghcr.io`, `pkg-containers.githubusercontent.com` | scorecard container image |
| | `index.docker.io`, `auth.docker.io`, `registry-1.docker.io`, `production.cloudflare.docker.com` | Docker Hub. `scorecard-action` called `index.docker.io` 160 times in its first block-mode run on `main` (all refused). The other three are the registry API's token, manifest and blob hosts, added so a lookup that gets further is not refused next |
| Dependency Review | `github.com`, `api.github.com` | dependency graph comparison, PR comment |
| | `api.deps.dev`, `api.securityscorecards.dev` | source repository and OpenSSF Scorecard lookups for added dependencies |
| Terramate + OpenTofu Setup | `github.com`, `get.opentofu.org`, `release-assets.githubusercontent.com` | OpenTofu and Terramate installers |
| Storage Optimizer | none | checkout only, which runs before the filter |
| RoPA Check | `pypi.org`, `files.pythonhosted.org` | Python dependencies |
| Retention Check | `pypi.org`, `files.pythonhosted.org` | Python dependencies |
| Privacy Review Gate | none | checkout only; the gate's test runs on fixtures |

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
Review Gate were already in `block`, and #139 added ten more and moved all
thirteen to `egress-filter`. The other harden-runner steps move to
`egress-filter` in `audit` next (#306 phase 3), then to `block` as each gets an
allowlist; #83 stays open until every job is in `block` and CI has been green
for a week.

The `egress-filter` post step writes the job summary: the destinations outside
the allowlist, with the processes that called them. In audit mode that list is
the allowlist to add.

Reusable workflows run in the calling repository and keep their own
settings; they are not covered here.

## Adding or changing a host

1. Run the job once with the new step. A blocked host makes the step that needs
   it fail; the job summary (written by the `egress-filter` post step) lists the
   refused hosts and the processes that called them.
2. Add the host to the job's `allowed-endpoints` in `ci.yml` and to the table
   above with the step that needs it, in the same PR.
3. Prefer disabling a tool's telemetry over allowlisting its telemetry host.
4. Never allowlist a wildcard broader than the vendor's own domain.

## Self-hosted runners

CI runs on Blacksmith's hosted runners; Sparkgeo has no self-hosted runners today. If one is added:

- Ephemeral: one job per VM or container, destroyed afterwards.
- No workflow from a fork may run on it.
- No production credentials on the runner; cloud access via OIDC only.
- `egress-filter` (or the native GitHub egress firewall once GA) runs with the
  same per-job allowlists.
- Runner lives in an isolated account or project with no route to production.
