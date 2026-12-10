# Backup and DR readiness checklist

The checklist behind [`dr-check-tofu.yml`](../.github/workflows/dr-check-tofu.yml) (issue #95, plan Steps 8 and 19). It gives every check in [`policies/dr/`](../policies/dr) a control and a minimum tier, fixes how a finding is suppressed, and lists the controls no scanner can verify. `tests/dr-check/run.sh` fails when the table below and the policy ids drift apart, and when [`docs/examples/dr/`](examples/dr) stops scanning clean.

## Tiers

Pick one tier per repository and record it in that repository's README (see [Manual controls](#manual-controls)). The tier decides which checks are required and which may be suppressed.

| Tier | RTO | RPO | Meaning |
|---|---|---|---|
| A | 1 hour | 15 minutes | Client-facing or revenue-bearing with state that cannot be rebuilt. Backups, replication and a second region are required. |
| B | 24 hours | 24 hours | State that must survive but can wait a day: internal tools, analytics stores, staging with real data. Backups in one region. |
| C | best effort | not applicable | Rebuilt from code and public inputs. No backup control is required; keep the IaC and the pipelines that rebuild it. |

A check is required at its minimum tier and every tier above it. Tier A requires every check; Tier B requires the Tier B rows; Tier C requires none.

## Checks

The `Check` column is the id checkov reports and the id to pass in `strict-checks`. The `SPK_DR_*` rows are the custom policies in `policies/dr/` (`spk_dr_1.yaml` to `spk_dr_3.yaml` are graph policies, `spk_dr_4.py` is a Python check); the rest are built-in checkov checks listed in `policies/dr/checks.txt`.

| Check | Control | Resource | Tier |
|---|---|---|---|
| `CKV_AWS_21` | Versioning enabled so deleted or overwritten objects can be restored | `aws_s3_bucket` | B |
| `CKV_AWS_144` | Cross-region replication to a bucket in another region | `aws_s3_bucket` | A |
| `CKV_AWS_133` | Automated backups with `backup_retention_period` of at least 7 days | `aws_db_instance`, `aws_rds_cluster` | B |
| `CKV_AWS_157` | Multi-AZ standby for automatic failover | `aws_db_instance` | A |
| `CKV_AWS_28` | Point-in-time recovery enabled | `aws_dynamodb_table` | B |
| `CKV_AWS_134` | Automatic snapshots with `snapshot_retention_limit` of at least 7 days | `aws_elasticache_cluster` | B |
| `CKV_AWS_166` | Backup vault encrypted with a customer-managed KMS key | `aws_backup_vault` | B |
| `CKV_GCP_78` | Object versioning enabled | `google_storage_bucket` | B |
| `CKV_GCP_14` | Automated backups enabled | `google_sql_database_instance` | B |
| `CKV_AZURE_206` | Geo-redundant replication (`GRS`, `GZRS` or `RAGRS`) | `azurerm_storage_account` | A |
| `CKV_AZURE_94` | Geo-redundant backup enabled | `azurerm_mysql_server`, `azurerm_mysql_flexible_server` | A |
| `CKV_AZURE_102` | Geo-redundant backup enabled | `azurerm_postgresql_server` | A |
| `CKV_AZURE_129` | Geo-redundant backup enabled | `azurerm_mariadb_server` | A |
| `CKV_AZURE_136` | Geo-redundant backup enabled | `azurerm_postgresql_flexible_server` | A |
| `CKV_AZURE_230` | `Standard` or `Premium` SKU so the cache has a replica | `azurerm_redis_cache` | A |
| `CKV_AZURE_111` | Soft delete so purged secrets and keys can be recovered | `azurerm_key_vault` | B |
| `SPK_DR_1` | Instance or cluster ARN listed in an `aws_backup_selection` | `aws_db_instance`, `aws_rds_cluster` | B |
| `SPK_DR_2` | File system ARN listed in an `aws_backup_selection` | `aws_efs_file_system` | B |
| `SPK_DR_3` | Table ARN listed in an `aws_backup_selection`, or point-in-time recovery enabled | `aws_dynamodb_table` | B |
| `SPK_DR_4` | Every rule sets `lifecycle.delete_after` and a `copy_action` with a destination vault. Checkov cannot see the destination vault's region: confirm it by hand (see [Manual controls](#manual-controls)) | `aws_backup_plan` | A |

### `strict-checks` by tier

The advisory run always comments on every finding. The strict run fails the job on the ids in `strict-checks`; set it from the repository's tier.

```yaml
# Tier B
strict-checks: CKV_AWS_21,CKV_AWS_133,CKV_AWS_28,CKV_AWS_134,CKV_AWS_166,CKV_GCP_78,CKV_GCP_14,CKV_AZURE_111,SPK_DR_1,SPK_DR_2,SPK_DR_3
# Tier A: the Tier B list plus
#   CKV_AWS_144,CKV_AWS_157,CKV_AZURE_206,CKV_AZURE_94,CKV_AZURE_102,CKV_AZURE_129,CKV_AZURE_136,CKV_AZURE_230,SPK_DR_4
# Tier C: leave strict-checks empty; the advisory comment still appears.
```

## Suppressing a finding

A finding may be suppressed for two reasons only. Start the reason with the tier or the exception issue, as below, so reviewers can tell the two apart. The report does not check the reason's wording: it lists a `checkov:skip` with no reason under "Suppressions without a reason" in the PR comment, and accepts any other text.

1. The control is above the repository's tier. Start the reason with the tier:

   ```hcl
   resource "aws_s3_bucket" "logs" {
     # checkov:skip=CKV_AWS_144:Tier C, logs are rebuilt from CloudTrail
     bucket = "app-logs"
   }
   ```

2. The control applies but cannot be met. Request a security exception with the [`security-exception` form](templates/security-exception.yml) (issue #81) in the organisation's private security repository, never in a public issue, and start the reason with that issue's number:

   ```hcl
   resource "aws_db_instance" "main" {
     # checkov:skip=CKV_AWS_157:exception #123, single-AZ until the client approves the Multi-AZ cost
     multi_az = false
     # ...
   }
   ```

One narrower case is not a third reason but a false positive: `SPK_DR_1` and `SPK_DR_2` look for a direct reference from an `aws_backup_selection`, so a resource selected by tag fails them. Skip with the tag as the reason, for example `# checkov:skip=SPK_DR_1:selected by tag backup=daily`.

For CDK stacks, `dr-check-cdk.yml` (issue #94) reports the cdk-nag NIST 800-53 rev 5 rules in `policies/dr/cdk-nag-rules.txt`. cdk-nag 3 replaced `NagSuppressions` with CDK's own acknowledgements; use the same reason text:

```ts
Validations.of(cacheBucket).acknowledge({
  id: 'NIST.800.53.R5::NIST.800.53.R5-S3BucketVersioningEnabled',
  reason: 'Tier C: cache objects are rebuilt from the source bucket on a miss',
});
```

An acknowledgement whose reason is under 20 characters is reported in the PR comment. On a rule in `strict-rules`, it does not count. Starter apps for TypeScript and Python are in [`docs/examples/dr/cdk`](examples/dr/cdk).

## Manual controls

Checkov sees the IaC, not what was exercised. These controls are confirmed by hand and their evidence recorded in a `## Disaster recovery` section of the repository README: the tier, and one row per item below with a link and a date.

| Item | Tier | Evidence | Cadence |
|---|---|---|---|
| Tier recorded in the README with the RTO and RPO it commits to | A, B, C | README section | On change |
| State backend bucket is versioned and, for Tier A, replicated | A, B, C | Backend configuration | On setup |
| Restore from backup into a scratch account or region, and the time it took | A, B | Issue or run log with the date | A: quarterly. B: yearly |
| Region failover exercised end to end (DNS, routing, secrets) | A | Runbook with the date it was last run | Yearly |
| Secrets and parameters present in the DR region | A | Replication configuration | On change |
| Backup vault access policy denies delete, or Vault Lock is on | A | Policy in the IaC | On setup |
| Every backup plan's `copy_action` destination vault is in another region (`SPK_DR_4` checks only that one is set) | A | Vault ARN and region in the IaC | On change |

Record each item in the repository README like this:

```markdown
## Disaster recovery

Tier: B (RTO 24 hours, RPO 24 hours)

| Item | Date | Evidence | Result |
|---|---|---|---|
| Restore from backup into a scratch account | 2026-11-30 | <link to the issue or run log> | Restored in 3 h 10 min |
```

## Examples

[`docs/examples/dr/aws/main.tf`](examples/dr/aws/main.tf) is a Tier A stack that passes every AWS check; the comment above each resource names the checks it satisfies. GCP and Azure examples are not written yet; the `Resource` column and the remediation text in the PR comment give the attribute to set.
