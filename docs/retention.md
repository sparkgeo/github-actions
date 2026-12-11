# Retention and residency in infrastructure code

SecOps plan Step 36 Standard (issue #120): "scheduled deletion jobs enforcing the retention table with logged evidence", and data residency from Step 17. `retention.yml` at the repository root is the retention table; `retention-check.yml` proves on every PR that the infrastructure implements it, and the merged diff is the evidence. The stores are the same ids as the asset inventory (#115) and `ropa.yml` (#119); the retention values must agree with the RoPA. Start from [`examples/retention.yml`](examples/retention.yml).

## `retention.yml`

```yaml
version: 1
defaults:
  allowed_regions: [ca-central-1, us-west-2]
  backup_expiry_grace: 35d
stores:
  aws_s3_bucket.ingest:         {retention: 90d, mechanism: lifecycle}
  aws_cloudwatch_log_group.api: {retention: 30d, mechanism: retention_in_days}
  aws_rds_cluster.app:          {retention: 35d, mechanism: backup_retention, residency: [ca-central-1]}
  aws_dynamodb_table.sessions:  {retention: 7d,  mechanism: ttl, ttl_attribute: expires_at}
```

`version` must be `1`; an unknown top-level or `defaults` key fails the check, so a typo such as `allowed_region` cannot switch residency off. Keys are OpenTofu addresses (`type.name`, module prefix included, `count`/`for_each` index included) or, for CDK, the CloudFormation logical id or the `aws:cdk:path` metadata of the resource. `retention` is `<n>d|m|y` (`m` is 30 days, `y` 365) or `until-<event>` (then only presence is checked, and `SPK_RET_6` has no upper bound). `mechanism` is one of `lifecycle`, `retention_in_days`, `backup_retention`, `ttl`; any other value fails. `residency` replaces `defaults.allowed_regions` for that store, and is enforced even when the resource has no `data-class` tag.

## Mechanisms per store type

| Store | Mechanism | What the policy reads (OpenTofu / CloudFormation) | Policy |
|---|---|---|---|
| S3 bucket | `lifecycle` | `aws_s3_bucket_lifecycle_configuration` referencing the bucket: of the enabled rules that cover the whole bucket (no prefix, tag or size filter), the soonest `expiration.days` equals the declared days; with `aws_s3_bucket_versioning` enabled, `noncurrent_version_expiration.noncurrent_days` too. A prefix-scoped rule leaves the other objects unexpired, so it does not count. CFN: `LifecycleConfiguration.Rules[].ExpirationInDays` (rules without `Prefix` or `TagFilters`), `NoncurrentVersionExpiration.NoncurrentDays`, `VersioningConfiguration.Status` | `SPK_RET_2` |
| CloudWatch log group | `retention_in_days` | `retention_in_days` / `RetentionInDays` equal to the CloudWatch value for the declared period (the smallest allowed value at or above it: `1y` is 365, `2y` 731, `7y` 2557); `0` or absent never expires | `SPK_RET_3` |
| RDS cluster or instance | `backup_retention` | `backup_retention_period` / `BackupRetentionPeriod` equal to the declared days (the DR check #93 sets the minimum, this sets the exact value) | `SPK_RET_4` |
| DynamoDB table | `ttl` | `ttl { enabled, attribute_name }` / `TimeToLiveSpecification` enabled, on `ttl_attribute` when declared; the application writes the expiry timestamp | `SPK_RET_5` |
| AWS Backup plan | (defaults) | every rule's `lifecycle.delete_after` / `Lifecycle.DeleteAfterDays`, and each `copy_action` lifecycle, is at most the longest declared retention in the table plus `backup_expiry_grace`; absent or `0` means never expire and fails | `SPK_RET_6` |
| any of the above | (entry) | every store in the table exists in the plan; every resource tagged `data-class: confidential` or `restricted` of these types has an entry | `SPK_RET_1` |
| any sensitive resource | (residency) | region of the resource (its provider configuration, including aliased and module providers and a root `var.region`, or the CDK manifest environment of the stack whose `templateFile` is the template) in `allowed_regions` or the store's `residency`. S3 replication destinations and backup `copy_action` vaults are checked when they are in the same plan or template (an S3 ARN has no region); otherwise the finding says the destination was not checked | `SPK_RES_1` |

Not covered and tracked per project: application-level deletion jobs for rows inside a database (the DSAR harness #122 tests erasure), object stores outside AWS, and Glacier vault locks.

## Backup expiry position

Backups keep data past the record's retention; that is expected, and bounded. The position: a backup, and each copy of it, may outlive the longest numeric retention in the table by at most `defaults.backup_expiry_grace` (35 days here: one monthly cycle plus a week of restore window). The bound is global, not per backup selection: one plan usually backs up several stores. Set the grace per repository in `retention.yml`; `SPK_RET_6` enforces it against every backup rule and copy. `SPK_DR_4` (#93) requires that every rule sets `delete_after` and copies to another vault; it does not set a minimum. A legal hold is a per-store `until-legal-hold` entry with the reason: then there is no upper bound, `SPK_RET_6` reports that the bound was not checked, and only "never expires" still fails.

## Why a script, not checkov

Issue #120 proposed checkov policies under `policies/privacy/`. Every check here compares the plan with an external table (`retention.yml`) and follows references between resources (bucket to lifecycle, versioning and replication; backup rule to vault), which checkov's per-resource and graph checks cannot read. So it is one script, like `SPK_AI_1` (`checkov/ai-logging.py`). `SPK_RET_6` is an addition to the issue: backups are the usual place data outlives its retention.

## Levels

| Finding | `none` | `mismatch` (default) | `all` |
|---|---|---|---|
| mismatch (`SPK_RET_2` to `SPK_RET_6`), entry missing or store absent (`SPK_RET_1`) | warn | fail | fail |
| unknown `mechanism` (`SPK_RET_1`) | warn | fail | fail |
| residency (`SPK_RES_1`), unknown region, destination outside the plan, uncheckable mechanism, unchecked backup bound | warn | warn | fail |

## GCP and Azure

The table format is the same; the policies cover AWS types only. Equivalents to add when a repository needs them: GCS `lifecycle_rule { condition { age } action { type = "Delete" } }`, Cloud Logging bucket `retention_days`, Cloud SQL `backup_configuration.transaction_log_retention_days` and `backup_retention_settings`, Bigtable and Firestore TTL policies; Azure Storage `lifecycle management policy` (`azurerm_storage_management_policy` `delete_after_days_since_modification_greater_than`), Log Analytics `retention_in_days`, Azure SQL `short_term_retention_policy`, Cosmos DB `default_ttl`. Residency: `location` on the resource.

## Consuming

The check needs the plan, and the plan needs cloud credentials; the reusable workflow holds none and runs no plan step. Produce the plan in your own job, which has the credentials (OIDC via `aws-oidc-auth`), and hand it over as a short-lived artifact. Never commit plan JSON: `tofu show -json` writes sensitive values in plaintext, and a committed plan does not prove anything about the code in the same PR.

```yaml
jobs:
  plan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      # checkout, aws-oidc-auth, setup-opentofu, then:
      - run: tofu init -input=false && tofu plan -input=false -out plan.out && tofu show -json plan.out > plan.json
        working-directory: infra
      - uses: actions/upload-artifact@<SHA>
        with: {name: plan-infra, path: infra/plan.json, retention-days: 1}
  retention:
    needs: plan
    permissions:
      contents: read
      pull-requests: write
    uses: sparkgeo/github-actions/.github/workflows/retention-check.yml@<SHA>
    with:
      actions-ref: <SHA>         # same SHA as above
      plan-artifact: plan-infra
      plan-json: plan.json       # path inside the artifact
      # CDK: upload cdk.out and set template: Prod.template.json (manifest.json beside it gives the region)
```

Or run the composite in the plan job itself (`uses: sparkgeo/github-actions/.github/actions/retention@<SHA>` with `plan-json: infra/plan.json`), as the asset inventory does: the plan never leaves that runner.

| Input | Default | |
|---|---|---|
| `retention-path` | `retention.yml` | relative to the repository root |
| `plan-artifact` | | artifact from an earlier job of the same run |
| `plan-json` / `template` | | path inside `plan-artifact`; one of them is required |
| `name` | | set a distinct value per call when one caller checks several stacks: it keys the concurrency group and the PR comment |
| `region` | | used when the plan or manifest gives none (a provider region that is not a constant or a root variable, an environment-agnostic stack) |
| `fail-on` | `mismatch` | `none`, `mismatch`, `all` (see Levels) |
| `comment` | `true` | one updating PR comment; a check that fails before it reports replaces it with a failure note |
| `runs-on` | `blacksmith-2vcpu-ubuntu-2404` | `ubuntu-latest` in a repository without Blacksmith |
| `timeout-minutes` | `10` | |
| `actions-ref` | required | pin to the workflow's SHA; the job fails otherwise (#282) |

Outputs: `store-count`, `finding-count`, `error-count`.
