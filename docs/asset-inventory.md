# Asset inventory

`inventory.json` is the per-repository asset register produced by the `asset-inventory` composite and published by `asset-inventory.yml` (SecOps plan Step 31, issue #115). It answers "what do we run, where, and who owns it" from plan and synth output, before anything is deployed. The JSON Schema is [`asset-inventory.schema.json`](asset-inventory.schema.json).

## Document

| Field | Meaning |
|---|---|
| `generated_at` | UTC time of the run |
| `repo` | `owner/name` the plans came from |
| `stack_kind` | `tofu` or `cdk`; `mixed` when merged inventories come from both |
| `required_tags` | tag keys checked for `tag_violations`; defaults to the [tagging standard](tagging-standard.md) |
| `counts` | `resources`, `taggable`, `violations` (resources missing at least one required tag) |
| `resources` | one record per resource, sorted by `stack` then `id` |
| `diff` | present on pull requests: `added` and `removed` (`{stack, id}`) and `retagged` (`stack`, `id`, `key`, `before`, `after`) against the last published inventory. `removed` only covers stacks present in this run, so a stack the caller did not plan this time is not reported as deleted |

## Resource record

```json
{ "id": "module.net.aws_subnet.private[0]", "type": "aws_subnet", "name": "private",
  "stack": "stacks/prod", "account": null, "region": "us-west-2", "taggable": true,
  "tags": { "owner": "team-platform", "project": "prescient", "environment": "prod", "data-class": "confidential" },
  "tag_violations": [],
  "source": { "repo": "sparkgeo/prescient-infra", "path": null, "line": null } }
```

| Field | OpenTofu | CDK |
|---|---|---|
| `id` | full address: module path, `for_each` key or `count` index included | CloudFormation logical id |
| `type` | provider resource type (`aws_s3_bucket`) | CloudFormation type (`AWS::S3::Bucket`) |
| `stack` | directory of the plan file under the input directory; `dir/stem` when one directory holds more than one plan | template file name without `.template.json` (`asset.*` bundles skipped) |
| `region` | `region` of the resource's provider configuration, aliases (`aws.west`) and `var.*` references resolved; inherited through module calls | null (templates are region-agnostic) |
| `account` | from the `account` input, else null | same |
| `identifier` | first stated name among `bucket`, `function_name`, `identifier`, `cluster_identifier`, `table_name`, `repository_name`, `domain_name`, `node_group_name`, `alarm_name`, `name`, `cluster_name`; null for types whose ARN carries a generated id (security groups, VPCs, certificates, user pools, ...) and when apply time generates the name | first set property of a fixed list in `inventory.py` (`BucketName`, `FunctionName`, `RoleName`, `TableName`, ... `DBInstanceIdentifier`, `Name`); null for the same generated-id types and for CDK-generated names |
| `taggable` | the type exposes `tags`, `tags_all`, `labels` or `effective_labels` | a common taggable type, or a tag property present |
| `tags` | `tags_all`, else `tags`, else `effective_labels`, else `labels`; a value unknown until apply is `(known after apply)` | `Properties.Tags`, or the type's own property (`FileSystemTags`, `HostedZoneTags`, `UserPoolTags`, `BackupVaultTags`, `BackupPlanTags`); list or map form |
| `source.path` | null: plan JSON carries no source positions | `Metadata["aws:cdk:path"]` |

Data sources, `AWS::CDK::Metadata` and anything that is not a managed resource are left out. `tag_violations` lists only missing keys; a value outside the standard's enum is the tagging gate's finding, not the register's. When the whole tag map is unknown until apply (a new resource whose `tags_all` comes from provider `default_tags`), the record carries `tags_unknown: true` and no violations: the register cannot tell yet. CDK resource types outside the built-in taggable list are reported once as a `::notice`, so a false negative is visible.

Input that cannot be read (bad JSON, wrong shape) is skipped with a warning, the same way for plans, templates, merged inventories and the diff base. A resource key seen twice across merged inventories keeps the first record and warns.

## Diagram

`inventory.dot` is always written. `inventory.svg` (Graphviz) is drawn from it when the composite's `svg` input is `true`. GitHub-hosted and Blacksmith images do not ship `dot`, so the composite installs the `graphviz` package with apt; an install failure, or `dot` running past 120 seconds, is a warning and the SVG is left out. Both group resources by project, environment, owner. Fill colour follows `data-class`: public green, internal blue, confidential yellow, restricted red, unclassified grey; a resource with `tag_violations` gets a red border. `inventory.mmd` is the same grouping as a Mermaid `flowchart` and is embedded in the PR comment while the inventory has at most `mermaid-max-nodes` resources. Labels are escaped for Mermaid, and table cells in the report are escaped for Markdown. The report lists at most 50 rows per section and is cut at 60,000 characters (GitHub's comment limit is 65,536); annotations stop after 10.

## Caller flow

Plan JSON never leaves the plan job. Each plan job runs the `asset-inventory` composite (with `svg: false`) on its own plan or `cdk.out` and uploads the output directory as an artefact named `asset-inventory-<name>`. One call to `asset-inventory.yml` then downloads every artefact that matches `inventory-artifacts`, merges them (`--stack inventory`), diffs against the published inventory, renders the diagram once and posts or publishes. The workflow fails when no inventory arrives.

| Workflow input | Default | Meaning |
|---|---|---|
| `inventory-artifacts` | `asset-inventory-*` | artefact name pattern to merge |
| `publish` | `true` | on push to the default branch, publish the release |
| `comment` | `true` | on same-repo pull requests, upsert the PR comment (skipped for Dependabot) |
| `mermaid-max-nodes` | `60` | largest inventory embedded as Mermaid |
| `required-tags` | `""` | override the tagging standard's keys |
| `runs-on` | `blacksmith-2vcpu-ubuntu-2404` | runner label |
| `timeout-minutes` | `15` | per job |
| `actions-ref` | required | ref of this repo to load the composite from; pin it to the same SHA as `uses:` |

The `inventory` job runs with `contents: read`. The `report` job runs no code from `actions-ref` and holds the caller's grant: `pull-requests: write` for the comment, `contents: write` to publish.

## Publishing

On a push to the default branch, `asset-inventory.yml` uploads `inventory.json`, `inventory.mmd`, `inventory.svg` (when drawn) and `SHA256SUMS` to the rolling `asset-inventory-latest` release of the calling repository. The release is created and edited with `--latest=false`, so it never displaces the repository's real latest release. Report runs share a concurrency group per repository and ref and never cancel each other, so two pushes do not interleave uploads. Consumers judge freshness from `generated_at`, not from the release date. Pull requests download that `inventory.json` as the diff base; a missing release gives a notice, any other download error a warning.

The release is as visible as the repository. On a public repository it publishes resource ids, regions, account ids (when given) and owner tags to anyone; leave `publish: false` there unless that is intended. The org-wide roll-up (#166) reads each repository's release.

## Org-wide register

The `asset-register` composite merges every repository's `asset-inventory-latest` inventory into the org register (issue #116). It runs once a day from [`docs/examples/asset-register-rollup.yml`](examples/asset-register-rollup.yml), copied into a **private** repository such as the org's security tracker. Never run it in a public repository: the register names private repositories and their resources, owners and unowned assets, and `data-classes.md` says where confidential and restricted data lives. A public repository's releases, issues, run logs and job summaries are readable by anyone.

| File | Content |
|---|---|
| `assets.json` | `generated_at`, `stale_days`, `teams_checked`, `collection` (`org`, `listed`, `collected`, `no_release`), `skipped` (`repo`, `reason`), `repos` (one row per repository: `generated_at`, `head_committed_at`, `stack_kind`, `resources`, `violations`, `age_days`, `lag_days`, `stale`), `counts` (`repos`, `assets`, `unowned`, `owner_pending`, `stale_repos`, `skipped`, `high_value`, `unowned_high_value`, `public`), `high_value_external` (the `external` entries of the high-value file) and `assets`: every resource record with `repo`, `unowned_reason`, `owner_pending`, `exposure` (the tag, default `internal`), `high_value` and `high_value_reason` added. An asset is high-value when it is `prod` with `data-class` confidential or restricted, `prod` and `public` on a client-facing type (API gateway, CDN, load balancer, Cloud Run, App Service), or listed by repo and id in the high-value file |
| `owners.md` | assets per owner, project and environment |
| `unowned.md` | assets with tag violations or a `team-*` owner that is not in the team list, then assets whose owner is known only after apply |
| `data-classes.md` | confidential and restricted assets with type, owner, stack and region |
| `high-value.md` | the high-value assets with exposure, owner and reason, plus the assets outside IaC (identity provider, CI/CD, billing) from the high-value file: the target set for Step 40 validation and the recovery order for Step 19; every row needs an owner |
| `kri.json` | the Section 3 key risk indicators the register can count, each with `value`, `threshold`, `breached` and `source`: `unowned_high_value_assets` (threshold 0), `unknown_internet_facing_assets` (`counts.unknown-asset` of the EASM `findings.json` given as `easm-findings`, threshold 3; unset without it), `unowned_assets` (0), `stale_inventories` (0), `agents_without_owner_or_kill_switch` (unset until the agent registry exists); `breached` lists the names over threshold |
| `register.dot`, `register.svg` | the org diagram, grouped project, environment, owner, nodes labelled with their repository |
| `summary.md` | the text posted to the tracking issue: collection counts, one row per repository, skipped repositories, unowned assets (first 50) |
| `SHA256SUMS` | checksums of the files above |

**Collection.** `collect.sh` lists the org's non-archived repositories, downloads each `asset-inventory-latest` release and checks `inventory.json` against its `SHA256SUMS`. The checksum catches corruption, not forgery: both files come from the same release. A repository without the release is counted, not skipped. Any other download error or a checksum mismatch skips the repository and is listed under "Skipped". If the repository list cannot be read or is empty, the run fails before anything is published. A record's `repo` is always `<org>/<repository name>`, never the inventory's own `repo` field, so one repository cannot file assets under another's name. A malformed inventory (a record without `id`, `type`, `name`, `stack`, `tags` or `tag_violations`) is skipped with a warning.

**Ownership rule.** An asset is unowned when it has tag violations (a required tag is missing) or its `owner` is a `team-*` value that is not in the team list. Other owner values, such as `<user>@sparkgeo.com`, are not checked here; the tagging gates check the owner pattern. The shipped `policies/tags/teams.yml` is empty, and an empty list switches the team check off: every run warns, the summary says so, and `teams-checked` is `false`. List the real teams in the private repository's copy (`teams-file`). A resource whose tags are known only after apply (`tags_unknown`) and has no owner tag is `owner_pending`: listed in `unowned.md`, not counted as unowned.

**Staleness.** An inventory is refreshed by a push to its repository's default branch, so a quiet repository is not stale. The roll-up compares `generated_at` with the default branch's last commit (`head_committed_at`): an inventory more than `stale-days` (7) behind it is stale. When the commit time is unavailable, the inventory's age from now is used instead. An inventory without `generated_at` is stale.

**Releases and the tracking issue.** The private repository keeps `asset-register-latest` (rolling, updated in place) and `asset-register-YYYY-MM-DD` (90 retained). The tracking issue "Asset register: unowned or stale assets" is opened or commented on while any asset is unowned, any inventory is stale, any repository was skipped or a key risk indicator is breached. It is closed only by a run that merged at least one repository and found none of these.

**High-value assets and KRIs.** The register derives `high_value` from the tags (see `assets.json` above). The high-value file (format: [`docs/examples/high-value.json`](examples/high-value.json)) adds what the rule cannot see: `resources` forces the flag on a record by `repo` and `id`, and `external` lists assets with no IaC record (identity provider, CI/CD, billing) with their owners. Keep the real list in the private repository and pass it as `high-value-file`: it names the org's most valuable targets. A high-value file that is given but is missing or cannot be parsed fails the run (exit 2), because dropping it would hide high-value assets; the example workflow passes the file only when it exists. An entry under `resources` that matches no inventory is a warning (a typo would otherwise drop it). A high-value asset counts as unowned when it has no owner, an owner known only after apply, or a `team-*` owner outside the team list. The EASM findings (`easm-findings`, from [`docs/examples/easm-scan.yml`](examples/easm-scan.yml)'s `easm-latest` release) supply `unknown_internet_facing_assets`; without the input the KRI is unset (never breached), and a file that is given but missing or unreadable fails the run (exit 2), so a broken download cannot close the tracking issue. Findings older than 14 days are still counted, with a warning and `(stale)` in the KRI's `source`. The KRI thresholds are the plan's org-level values; the easm composite's `unknown-threshold` is a separate per-scan alert.

**Clearing the register.**

| Entry | Fix |
|---|---|
| unowned: `missing <tags>` | add the tags to the resource (or its provider `default_tags`) and merge; the next inventory clears it |
| unowned: `owner team-x is not in the team list` | correct the owner tag, or add the team to the private repository's team list |
| stale | rerun `asset-inventory.yml` on the default branch of that repository; check that its `publish` input is on |
| skipped: download failed | check that the App is installed on the repository; a transient API error clears on the next run |
| skipped: checksum mismatch | rerun `asset-inventory.yml` on the default branch so the release is republished |
| skipped: malformed inventory | the producer is out of date or the file was edited by hand; rerun with the current `asset-inventory` composite |
| owner known after apply | nothing; the inventory after the next default-branch push lists the applied tags |
| KRI `unowned_high_value_assets` | give each high-value row in `high-value.md` an owner: the resource's `owner` tag, or `owner` on the entry in the private high-value file |
| KRI `unknown_internet_facing_assets` | claim or remove each unknown host in the EASM `unknown-assets.md` ([docs/easm.md](easm.md)) |
| KRI `stale_inventories`, `unowned_assets` | the stale and unowned rows above |

**Auditors.** A dated snapshot in the private repository is the evidence for that day (the date is an example):

```bash
gh release download asset-register-2026-10-12 -R <org>/<private repo> -D register-2026-10-12
cd register-2026-10-12 && sha256sum -c SHA256SUMS
```

**App setup (org admin).** Create a GitHub App with repository permissions `Contents: read` and `Metadata: read`, and install it on all repositories. In the private repository, create an environment `asset-register` whose deployment branch rule allows only the default branch, and store the App id and private key there as `ASSET_REGISTER_APP_ID` and `ASSET_REGISTER_APP_PRIVATE_KEY`. Repository secrets would be readable by a workflow pushed on any branch; the key reads every repository in the org. The workflow mints a short-lived token per run with `actions/create-github-app-token`.

## Live drift

[`docs/examples/asset-drift.yml`](examples/asset-drift.yml) (issue #117) compares each AWS account with the register on weekdays. Copy it into the **same private repository** as the roll-up: it reads that repository's `asset-register-latest` release with its own token, and its report lists account resources and owners. It refuses to run in a public repository. Per account (one matrix entry each): the [`aws-oidc-auth`](../.github/actions/aws-oidc-auth/action.yml) composite assumes the read-only role ([`oidc-trust-policies.md`](oidc-trust-policies.md#asset-drift-role-read-only)), the [`steampipe`](../.github/actions/steampipe/action.yml) composite runs `select arn, name, region, account_id, tags from aws_tagging_resource` over every enabled region (`aws-regions: "*"`), and the [`asset-drift`](../.github/actions/asset-drift/action.yml) composite compares the rows with the register.

| List | Meaning |
|---|---|
| untagged | live resource missing a required tag (an empty value counts as missing) |
| unmanaged | live resource with no register record of the same service and name |
| orphaned | register record of this account with no live resource |
| unmatchable | register record that cannot be checked: no identifier, never tagged, or no `account` in its inventory |

Matching uses the record's `identifier` and the ARN's service: an ARN matches when its resource part, a path segment or a path suffix equals the identifier (`role/path/name`, `log-group:/aws/lambda/x`, `loadbalancer/app/name/id`, `parameter/a/b`, a Secrets Manager suffix). A name declared in two repositories marks both records present. A record can be orphaned only when its inventory carries an `account` (set `account` on the `asset-inventory` composite) and its tags put it in the tagging API's view.

**Limits.** The Resource Groups Tagging API lists only resources that carry or once carried a tag. A resource created with no tags is in no list; the report says so. An empty query result fails the run instead of reporting every record as orphaned. A service control policy that denies a region makes the all-region query fail: set `aws-regions` to the allowed regions.

**Releases and the tracking issue.** drift.json, report.md and the raw query are kept 90 days in the `asset-drift-<account>` artefact. One issue per account ("Asset drift: account 123456789012") is opened or updated while any of the first three lists is non-empty; the report lists 50 rows per list and points to drift.json for the rest. A clean run closes the issue.

**Clearing drift.**

| Entry | Fix |
|---|---|
| untagged | add the missing tags in IaC (provider `default_tags` or the resource's tags); for a hand-made resource, tag it and import it, or delete it |
| unmanaged | declare it in a repository's IaC and import it, or delete it; until its repository's next inventory, the same resource also shows as unmanaged |
| orphaned | the resource was deleted outside IaC: remove it from the code, or recreate it with an apply |
| unmatchable: no identifier | nothing; the type's ARN carries a generated id |
| unmatchable: never tagged | tag the resource in IaC; it is then checked |
| unmatchable: no account | set `account` on the repository's `asset-inventory` composite |

## Topology add-ons (not wired)

The register is a flat list grouped by tags; it does not draw dependencies. When a topology view is needed, two tools produce one from the same inputs and can run as an extra step in the caller:

- `inframap` reads the OpenTofu plan or state and draws provider-aware connection graphs (`inframap generate plan.json | dot -Tsvg`).
- `cdk-dia` draws CDK construct trees from `cdk.out` (`npx cdk-dia`).

Both need their own installs and egress; neither is part of the composite.
