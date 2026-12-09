# Record of processing activities as code

SecOps plan Step 36 Baseline and Standard (issue #119; GDPR Art. 30, PIPEDA principle 4.8 openness). `ropa.yml` at the repository root is the record; `ropa-check.yml` validates it against [`policies/privacy/ropa.schema.json`](../policies/privacy/ropa.schema.json) and checks it for completeness against what the other scanners found: every confidential or restricted store in the asset inventory (#115) has an activity, and every third-party sink in the privado data-flow report (#99) has a processor row. Declared once, checked everywhere: the inventory and the flow map are checked against the record, not the other way round. Start from [`examples/ropa.yml`](examples/ropa.yml).

## Fields

| Field | Required | How to fill it | Art. 30 | Plan column |
|---|---|---|---|---|
| `id` | yes | Stable slug (`ingest-user-locations`); referenced by `retention.yml` (#120) and the DSAR harness (#122). | | |
| `purpose` | yes | One sentence a data subject would understand; at least 10 characters, so a placeholder (`TBD`, `?`) is a schema error. | 30(1)(b) purposes | purpose |
| `lawful_basis` | yes | `consent`, `contract`, `legal_obligation`, `vital_interests`, `public_task` or `legitimate_interests`; the last needs `lia`, a path to the assessment. | (Art. 6) | lawful basis |
| `data_subjects` | yes | Who the data is about: `end-users`, `client-staff`, `employees`, `survey-respondents`. | 30(1)(c) categories of data subjects | |
| `data_categories` | yes | From the enum: `identity`, `contact`, `location`, `financial`, `credentials`, `device`, `usage`, `content`, `employment`, `health`, `government_id`, `biometric`, `other`. | 30(1)(c) categories of personal data | |
| `special_categories` | no | `true` for Art. 9 data (health, biometric, ...); expect `classification: restricted` and a `dpia`. | 30(1)(c) | |
| `classification` | yes | `internal`, `confidential` or `restricted` from [`data-classification.md`](data-classification.md); personal data is never Public. A `confidential` store under an `internal` activity is flagged. | | classification |
| `stores` | yes | Inventory resources (#115). `stack:id` (`"stacks/prod:aws_rds_cluster.app"`, quoted inside a `[...]` list) names the resource in one stack; a bare id (`aws_rds_cluster.app`) covers that id in every stack, and the check notes when it is in more than one. The check reports each sensitive store (by `stack:id`) with no activity, and a store the inventory no longer has. | 30(1)(g) security measures by reference | storage location |
| `sinks` | no | Third-party processors, matched case-insensitively and never as a substring: the vendor label (`sendgrid` matches `api.sendgrid.com`, the label before the top-level domain), a domain (`sendgrid.com` matches it and its subdomains), or the full privado sink id. `api`, `com` or `crm` match nothing. A sink in the report with no row is a missing processor; a row with no sink is an orphan. | 30(1)(d) recipients | processor |
| `retention` | yes | `90d`, `18m`, `7y` or `until-<event>` (`until-account-deletion`); keep it equal to the entry in `retention.yml` (#120); not checked until #120 lands. | 30(1)(f) erasure time limits | retention |
| `subject_keys` | for DSAR | Tables and columns that reference the data subject, one `{table, column, erase}` entry each (`{table: users, column: id}`, `{table: audit_log, column: subject_id, erase: anonymise}`); `erase` is `delete` (default) or `anonymise` for rows that must stay. The DSAR harness (#122) asserts the export covers them, erasure clears them and anonymised rows stay. Needs `ropa-check.yml` pinned at or after #122. | 30(1)(c) | |
| `processor_dpa` | with sinks | Paths or links to the DPA per processor; absent with sinks is a note. | 28(3) | |
| `transfer_mechanism` | no | `none`, `adequacy`, `sccs`, `bcrs`, `consent` for a processor outside the subjects' jurisdiction. | 30(1)(e) transfers | |
| `owner` | yes | Team or person accountable; should match the inventory `owner` tag (not checked). A placeholder (`TBD`, `n/a`) is a missing row. | 30(1)(a) controller / representative | |
| `dpia` | no | Path to the DPIA when one was needed (special categories, large-scale monitoring, new technology). | (Art. 35) | |

## Checks and levels

| Finding | `none` (Baseline) | `missing` (Standard, default) | `all` |
|---|---|---|---|
| schema error (unknown field, bad enum, bad retention, placeholder purpose, missing required field, `legitimate_interests` without `lia`); a given inventory or report path that is missing or not JSON | fail | fail | fail |
| sensitive store without an activity; third-party sink without a processor row; placeholder owner | warn | fail | fail |
| store not in the inventory; sink not in the report | warn | warn | fail |
| sinks without `processor_dpa`; `internal` activity on a sensitive store; a bare store id in several stacks | note | note | note |

Without an inventory or a report the corresponding check is skipped, and the summary and PR comment say so. A failed download (no `actions: read`, an API error) is a warning that names the error; only "not published yet" is a notice.

The default inputs are the default branch's inventory and data-flow map, so a PR is checked against the code as it was before the PR. A PR that adds a processor shows as a missing row on the first PR after it merges; a PR that adds the row together with the code shows it as an orphan until then, which only fails at `fail-on: all`. To check a PR against its own map, run `pii-dataflow.yml` and `asset-inventory.yml` in the same workflow and pass their reports as `privado-report-path` and `inventory-path`.

## Where the inputs come from

- Inventory: `inventory-path` (a committed `inventory.json`) or, when empty, the `asset-inventory-latest` release that `asset-inventory.yml` publishes on the default branch (#115).
- privado report: `privado-report-path` (committed `report.json` or `privado.json`) or, when empty, `privado.json` from the newest `privado-baseline` artefact (90 days) that a `pii-dataflow.yml` push run on the default branch of this repository uploaded (#99); fork and PR runs are never read. Needs `actions: read`. A repository that calls `pii-dataflow.yml` with `name: api` passes `privado-name: api`; one call checks one map.

## Consuming

```yaml
jobs:
  ropa:
    permissions:
      contents: read
      actions: read          # privado-baseline artefact
      pull-requests: write   # the comment
    uses: sparkgeo/github-actions/.github/workflows/ropa-check.yml@<SHA>
    with:
      actions-ref: <SHA>     # same SHA as above
      # fail-on: none        # Baseline tier while the record is being written
```

The evidence for an audit is the merged `ropa.yml` plus the green check with both inputs present: every confidential or restricted store in the inventory and every third-party sink in the default branch's data-flow map has a row. It does not prove what the inputs miss (a store without a `data-class` tag, a processor privado does not detect).

## Versioning

Within `version: 1`, schema changes are additive: a new optional field or enum value. A new required field or a tighter rule comes with `version: 2`. Pin `actions-ref` to the same SHA as the `uses:` line so the schema only changes when you move the pin.
