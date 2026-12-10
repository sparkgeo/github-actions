# Tagging standard

Every cloud resource and Kubernetes workload Sparkgeo runs carries the same five tags, so cost, ownership, blast radius, exposure and data handling can be answered from inventory alone (SecOps plan Step 31, issue #114). The machine-readable standard is [`policies/tags/standard.yml`](../policies/tags/standard.yml); this page explains it.

## Required tags

| Key | Values | Purpose |
|---|---|---|
| `owner` | `team-<name>` or `<user>@sparkgeo.com` (Kubernetes labels: `<user>_at_sparkgeo.com`) | Who is paged and who approves changes |
| `project` | 3 to 40 characters, lowercase letters, digits and hyphens | Groups resources for cost and inventory |
| `environment` | `dev`, `staging`, `prod`, `shared` | Drives backup tier, retention and change control; `shared` is for cross-environment infrastructure such as CI runners and registries |
| `data-class` | `public`, `internal`, `confidential`, `restricted` | Highest tier the resource stores or processes, per the [data classification policy](data-classification.md) (issue #100) |
| `exposure` | `public`, `internal` | Whether the resource is reachable from the internet. `public` records seed the weekly [external attack-surface scan](easm.md) (issue #184) and move a finding on the resource one SLA row up (plan Step 25 asset context) |

Optional: `cost-center` (when billing is split below project level) and `client` (billable client resources).

Tags are lowercase keys. Values are literal where the enforcement point can see them; a Terraform variable or a CDK token is accepted at lint time and must be checked by the environment that resolves it.

## Where it is enforced

| Stack | What checks it | What happens on a miss |
|---|---|---|
| Terraform / OpenTofu, AWS | tflint `aws_resource_missing_tags` with [`policies/tags/tflint/aws.tflint.hcl`](../policies/tags/tflint/aws.tflint.hcl), run as a second pass by the `tflint` composite (`require-tags`). A `provider "aws"` block with `default_tags` covering the five keys satisfies every resource, including those in local child modules: the pass runs on root modules only. It checks that each key is present, not its value | Inline annotation per resource; a miss counts as `high`, so the job fails at the default `fail-on-severity` and only reports at `critical` or `none` |
| Terraform / OpenTofu, Azure | tflint `azurerm_resource_missing_tags` with [`azurerm.tflint.hcl`](../policies/tags/tflint/azurerm.tflint.hcl) (`tags-provider: azurerm`); Azure has no provider-level default tags | Same |
| Terraform / OpenTofu, providers | checkov `SPK_TAG_1` (AWS `default_tags`) and `SPK_TAG_2` (Google `default_labels`) in [`policies/tags/checkov/`](../policies/tags/checkov); not yet loaded by a reusable workflow, so run checkov with `--external-checks-dir` | Failed check in the checkov report |
| Terraform / OpenTofu, GCP resources | No tflint rule exists in the Google ruleset; rely on `SPK_TAG_2` and provider `default_labels` | |
| Helm / Kustomize | `tags.rego` in the k8s-policy bundle, loaded with the standard as data when `require-tags` is on: labels on `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob` and `Namespace` | Deny per missing or invalid label, job fails |
| AWS CDK | `RequiredTagsAspect` ([Python](examples/cdk/required_tags_aspect.py), [TypeScript](examples/cdk/required-tags-aspect.ts)) applied to each stack; reads the tags resolved by `Tags.of(stack).add(...)` | Error annotation per resource, `cdk synth` fails |

## Adopting it

- Terraform: add `default_tags` (AWS) or `default_labels` (Google) to every provider block; Azure resources tag individually or through a shared `locals.tags` map.
- Helm: put the five labels in `metadata.labels` of every workload template and namespace, sourced from `values.yaml` so each release sets them once.
- CDK: `Tags.of(stack).add(key, value)` for the five keys, then `RequiredTagsAspect.apply(stack)`.
- Turning the gate off (`require-tags: false`) is a reviewed exception, not a default; record the reason in the calling workflow.

### Existing callers

`exposure` (`public` or `internal`) became the fifth required key in issue #184. Callers that tag the four earlier keys fail on its first run: add it to the provider `default_tags`, the chart labels or the CDK tags, and use the report-first settings below until it is in. The `asset-inventory` and `asset-drift` composites count a missing `exposure` too; pass `required-tags: owner,project,environment,data-class` to keep the old report during the change.

`require-tags` defaults to `true` on `lint-iac.yml`, `k8s-policy.yml` and both composites, so a repo gets the gate as soon as it moves `actions-ref` to a SHA that includes it. To roll it out without a red build, report first, then block:

```yaml
jobs:
  lint-iac:
    uses: sparkgeo/github-actions/.github/workflows/lint-iac.yml@<sha>
    with:
      actions-ref: <sha>
      tags-provider: azurerm        # aws (default) or azurerm; GCP is not checked by tflint
      fail-on-severity: critical    # tag misses become warnings; drop this once tagged
  k8s-policy:
    uses: sparkgeo/github-actions/.github/workflows/k8s-policy.yml@<sha>
    with:
      actions-ref: <sha>
      require-tags: false           # exception: <reason>; remove once labels are in the charts
```

`fail-on-severity: critical` also relaxes the gate's other findings for that run; use `require-tags: false` with a recorded reason if that is not acceptable.

## Changing the standard

Edit `policies/tags/standard.yml`, then keep the mirrors in step: the tflint `tags` lists, the checkov policy attributes, and `REQUIRED` in the two CDK aspect files. `tests/tagging/run.sh` exercises every enforcement point against pass and fail fixtures and fails when a mirror's tag keys differ from the standard.
