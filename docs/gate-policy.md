# Gate policy: one severity vocabulary for every scanner

Every scanning workflow in this repo that can block a merge takes the same
input, `fail-on-severity`, with the same five values. A consuming repo sets one
posture and it means the same thing in every gate. This implements the Findings
SLA framework (SecOps plan Step 25): the same signal always produces the same
gate, across all tools and all teams.

## Vocabulary

| `fail-on-severity` | Fails when the highest finding is… | SLA row (plan Step 25) |
|---|---|---|
| `critical` | CVSS ≥ 9.0 | Critical: 48 h production, 7 days non-production |
| `high` | CVSS ≥ 7.0 | High: 7 days, 30 days |
| `medium` | CVSS ≥ 4.0 | Medium: 30 days, 90 days |
| `low` | CVSS ≥ 0.1 | Low: 90 days or next maintenance |
| `none` | never on severity; findings are reported, the job passes (exceptions below: `MAL-*` advisories, dependency-review) | advisory rollout only |

`moderate` is accepted as an alias for `medium` because `actions/dependency-review-action`
uses that word natively. New workflows must not introduce other aliases.

Defaults: `critical` for osv-scanner (`dep-scan-app.yml`) and the shared
`severity-gate`; `high` for `dependency-review` (`license-scan.yml`), checkov (`iac-scan.yml`) and
tflint (`lint-iac.yml`) and conftest (`k8s-policy.yml`), whose findings are configuration errors rather than
CVEs; `high` also for trivy on Helm and Kustomize (`k8s-scan.yml`), a PR gate on deployment packages whose
image CVEs still use the CVSS rule. A consuming repo tightens by passing a lower value.

## Mapping for tools without CVSS

Lint-style scanners report levels, not scores. They map as follows and the
composite does the translation, so callers never see the tool-native word.

| Tool level | Canonical |
|---|---|
| `error` | `high` |
| `warning` | `medium` |
| `notice` / `info` | `low` |

So `fail-on-severity: high` on `lint-iac.yml` means "fail on tflint errors",
and `medium` means "fail on warnings too". Lint levels top out at `error`, so
`critical` fails on errors the same as `high`. With `none`, findings are
reported and the job passes, but a tflint run that fails to start (bad
`.tflint.hcl`, HCL parse error) still fails.

## Reachability gate (govulncheck)

`dep-scan-go.yml` takes `fail-on` instead of `fail-on-severity`: govulncheck
carries no CVSS, so the five values cannot apply. It gates on reachability:

| `fail-on` | Fails when… |
|---|---|
| `reachable` (default) | any advisory's vulnerable function is called from the scanned module |
| `none` | never; every advisory is reported (advisory rollout) |

Imported-but-not-called and module-only advisories never block. The CVSS gate
for `go.sum` stays with `dep-scan-app.yml` (osv-scanner) at
`fail-on-severity`, so a Go repo calls both. A failed scan (the module does
not build, the database is unreachable, no package matched) or a result with
no govulncheck config message always fails.

## Secrets are not configurable

A secret finding is always blocking, in every environment, at every tier
(plan Step 25 Baseline: "secrets always hard-blocked"). `secrets-precommit.yml`
and `secrets-scan.yml` therefore take no `fail-on-severity`. Their inputs
control *what counts as a finding*, not how severe it is:

| Workflow | Input | Meaning |
|---|---|---|
| `secrets-precommit.yml` (gitleaks) | `fail-on-finding` (default `true`) | `false` reports without blocking. Allowed only for a time-boxed advisory rollout on a repo with a pre-existing history to clean; never on a repo at Standard tier or above. |
| `secrets-scan.yml` (trufflehog) | `only-verified` (default `true`) | `true` blocks on verified live credentials and warns on unverified matches; `false` blocks on both. |

## Implementation

Tools with a native threshold (`actions/dependency-review-action`, tflint) get
the canonical value translated inside their composite. Tools with no native
gate (osv-scanner, grype, trivy) hand their findings file to
the shared `severity-gate` gate, which emits one annotation per affected
package (titled with the scanner's name) and applies the table above. The
`severity-gate` composite also exposes `max-score`, `max-severity` and
`malicious-count` outputs; osv-scanner runs the script directly by path, so it
stays at the caller's ref, and does not re-export them. Its script is `.github/actions/severity-gate/gate.sh`; its tests are
`tests/severity-gate/run.sh` and `tests/osv-scanner/run.sh` (recorded
osv-scanner 2.4.0 output), run in CI. The tflint and dependency-review
mappings live in each composite's `map-severity.sh`, tested by
`tests/severity-mapping/run.sh`.

One exception to the severity table: an OpenSSF malicious-package advisory
(`MAL-*` in osv-json) has no CVSS score, so no threshold would ever block it.
With `fail-on-malicious: true` (the default) the gate fails on any such
advisory whatever `fail-on-severity` says.

An osv-json advisory group with no CVSS score is scored from a severity label
on any of its advisories (GitHub advisories carry one), at the threshold the
label names: `CRITICAL` 9.0, `HIGH` 7.0, `MODERATE`/`MEDIUM` 4.0, `LOW` 0.1. A
group with neither scores 0, and its warning says to review it by hand. A
findings file the gate cannot read fails the job rather than passing it.

A trivy-json finding (the `trivy` composite, used by `serverless-scan.yml`, and the `trivy-image` composite, used by `container-scan.yml`)
scores its highest CVSS v3 or v4 base score from any source trivy reports,
else its `Severity` label at the same thresholds (`UNKNOWN` scores 0 and asks
for review). Findings are grouped per package, version and package type.

`serverless-scan.yml` has two thresholds: `fail-on-severity` for the package
scan (this table) and `policy-fail-on-severity` for its checkov policy checks,
which use checkov's own severity mapping (see the `checkov` composite).

| Workflow / composite | Native gate | How the vocabulary is applied |
|---|---|---|
| `dep-scan-app.yml` / `osv-scanner` | no | `severity-gate`, format `osv-json` |
| `container-scan.yml` / `trivy-image`, `serverless-scan.yml` / `trivy` | no (trivy's `--severity` filters by label only and is not used) | `severity-gate`, format `trivy-json`: highest CVSS v3 or v4 base score from any source, else trivy's label (CRITICAL 9.0, HIGH 7.0, MEDIUM 4.0, LOW 0.1; UNKNOWN 0). `trivy-image` also blocks on any secret found in the image, whatever the threshold (see above) |
| `sast-scan.yml` / `codeql-gate` | no (CodeQL reports; Code Scanning merge protection is a separate, repo-level setting) | mapped in `gate.sh` from each rule's `security-severity` score: critical 9.0, high 7.0, medium 4.0, low 0.1. Quality results (no score, or below 0.1) are reported and never block. Fails closed: a failed detect or analyze job, no SARIF (unless `none`), a file that is not SARIF, or a score that is not a number fails the gate. Code Scanning dismissals do not reach the gate; accepted risk goes in the CodeQL `config-file` (`query-filters`) |
| `sast-precommit.yml` / `semgrep` | no (`--error` fails on any finding, whatever its level; the composite does not use it) | mapped in `gate.sh`: CRITICAL → `critical`; ERROR, HIGH → `high`; WARNING, MEDIUM → `medium`; INFO, LOW → `low`. A failed scan (bad config, rule fetch failure) always fails; so does a scan that covered no files, unless the threshold is `none`. A rule that sets `metadata.security-severity` (Critical, High, Medium, Low, Info; GitLab sast-rules do) is ranked at the higher of the two. The same mapping applies with `engine: opengrep` (#314) |
| `sbom-scan.yml` / `grype` | no (grype's `--fail-on` uses labels only and is not used) | `severity-gate`, format `grype-json`: highest CVSS base score on the match or its related vulnerabilities, else grype's label (Critical 9.0, High 7.0, Medium 4.0, Low 0.1; Negligible and Unknown 0) |
| `cspm-scan.yml` / `prowler` | no (prowler exits 3 on any failed check; the composite passes `--ignore-exit-code-3`) | mapped in `report.py` from prowler's own severity: Critical → `critical`, High → `high`, Medium → `medium`, Low → `low`; Informational is reported and never blocks; any other value counts as `high`. Only failed, unmuted findings count. Fails closed: an OCSF file that is missing, empty of JSON, truncated or not an array fails the gate, and so do credentials that expired mid-scan |
| `iac-scan.yml` / `checkov` | no severities: checkov runs offline and a Prisma Cloud API key is ignored | every finding counts as `high`: `high`, `medium`, `low` block on any finding; `critical` and `none` never block. Unparsable files block at every threshold |
| `lint-iac.yml` / `tflint` | `--minimum-failure-severity` | mapped in the composite; `minimum-failure-severity` input kept as a deprecated alias |
| `dependency-review` | `fail-on-severity` + `vulnerability-check` | `medium` → `moderate`; `none` → `vulnerability-check: false`, which turns vulnerability reporting off (upstream has no report-only mode that keeps the licence gate blocking); the licence check still runs |
| `k8s-scan.yml` / `k8s-scan` | no (trivy's `--severity` filters by label only and is not used) | image CVEs: `severity-gate`, format `trivy-json`, as for `trivy-image`. Misconfigurations (no CVSS score) map trivy's label 1:1 in `gate.sh`: CRITICAL → `critical`, HIGH → `high`, MEDIUM → `medium`, LOW and UNKNOWN → `low`. A secret blocks at every threshold, `none` included. Fails closed: a render failure, a failed trivy run, an image that cannot be pulled, or a result file that is not trivy JSON always fails; nothing to scan fails unless `none` |
| `k8s-policy.yml` / `k8s-policy` | no (conftest `deny` / `warn` levels) | mapped in `gate.sh`: `deny` → `high`, `warn` → `medium`; `critical` blocks on denies the same as `high`. A render failure or no targets always fails |
| `pipeline-posture.yml` / `pipeline-posture` | no (poutine reports SARIF levels) | mapped in `summary.sh`: `error` → `high`, `warning` → `medium`, `note` → `low`; `critical` fails on errors the same as `high`. Default `none` (weekly report-only; findings go to the Step 25 queue). Input that is not SARIF 2.1.0 always fails |
| `dast-nuclei.yml` / `nuclei` | no | mapped in `gate.py` from each finding's template severity: `critical`, `high`, `medium` and `low` map one to one; `info` and `unknown` are reported and never block. Fails closed: a target that does not answer, a host nuclei drops partway through the scan, or an export the gate cannot read fails the job |
| `dast-scheduled.yml` / `dast-report` | no | mapped in `report.py`: ZAP alerts as in the `zap-baseline` gate (High → `high`, `critical` blocks on High, same rules file, only alerts at `target-url`'s origin), nuclei findings by template severity one to one; `info` never blocks. Fails closed: a scan whose results are missing or unreadable, or a ZAP report with nothing at the target |
| `dast-api.yml` / `zap-api` | no (ZAP's exit codes are not used: `-I`) | the `zap-baseline` gate (same mapping, rules file and fail-closed cases), counting only alerts at `target-url`'s origin; fails when the report has no site there |
| `dast-baseline.yml` / `zap-baseline` | no (ZAP's own WARN/FAIL exit codes are not used: `-I`) | mapped in `gate.py` from ZAP risk: High → `high`, Medium → `medium`, Low → `low`, Informational never blocks; `critical` blocks on High the same as `high`. A rules-file `FAIL` blocks at any level, also with `none`; `IGNORE`, `OUTOFSCOPE` drop alerts. A scan that does not finish, or a report the gate cannot read, always fails |
| `dep-scan-go.yml` / `govulncheck` | n/a (no CVSS) | `fail-on: reachable` or `none`, see [Reachability gate](#reachability-gate-govulncheck) |
| `secrets-precommit.yml`, `secrets-scan.yml` | n/a | not configurable, see above |
| `lint-app.yml` (MegaLinter), `lint-helm.yml` (kubeconform) | n/a | any error blocks; these are correctness checks, not severity-ranked findings |
| `malicious-package-check.yml` / `guarddog` | no (GuardDog labels packages) | mapped in `gate.py` from GuardDog's package label: `critical` and `high` block on `high_risk`, `medium` adds `suspicious`, `low` adds `low`. Fails closed: a package GuardDog could not analyse blocks unless the threshold is `none` or a reviewer allowlists `unanalysed` for it; a verify run that fails twice fails the job |
| `infracost` / `gate.py` (cost gate) | n/a | USD and percent thresholds, not severities: see [`cost-gate.md`](cost-gate.md). Unreadable or non-numeric Infracost output always fails |

## Adding a new scanner

1. Expose `fail-on-severity` with exactly the five values above and a default
   from the Baseline tier.
2. If the tool scores findings, write a `format` reader for `severity-gate`
   and add fixtures to `tests/severity-gate/`.
3. If the tool reports levels, map them in the composite using the table above
   and document the mapping in the input description.
4. Never add a second severity input with a different name.

## Likelihood override (EPSS, KEV, LEV)

Advanced tier, opt-in with `epss-override: true` on `dep-scan-app.yml`. The
`epss-kev-override` composite rewrites the findings file ahead of
`severity-gate`, so the gate itself is unchanged. CVSS sets the row; these
move it (plan Step 25, Remediation SLA Table):

| Rule | Condition, per advisory (all its CVE aliases) | Effect |
|---|---|---|
| Up | EPSS ≥ `epss-threshold` (default 0.10), or on CISA KEV, or NIST LEV ≥ 0.5 (counts as a KEV hit; `kev: false` turns off both) | critical (9.0) |
| Down, `downgrade: true` | CVSS high or critical, and every CVE is in the EPSS feed with EPSS < 0.01, is not on KEV, and has LEV < 0.1. A CVE missing from the feed is unknown and blocks the downgrade, and so does EPSS history spanning less than 60 days | one row down |
| Runtime relevance, `runtime-relevance-file` (composite input only: `dep-scan-app.yml` does not pass it until the #179 export exists) | every CVE is `relevant: false` for that package in every row of the #179 export; one workload that loads it, or does not know, keeps the row; an export that is not `schema_version` 1, has no timezone-aware `generated_at`, or is older than `runtime-relevance-max-age-days` (default 3) lowers nothing | one row down, after the others |

A moved finding takes the floor score of its new row (9.0, 7.0, 4.0, 0.1), and
each of its advisories the matching `database_specific.severity` label, which
DefectDojo's OSV parser reads (#185); low
does not drop further. Modifiers stack, so a KEV-listed CVE in a package the
workload never loads lands at high. `MAL-*` advisories have no CVE and pass
through untouched, so `fail-on-malicious` still blocks them.

**Data.** KEV and EPSS come from the #109 mirror (`threat-feeds` composite), so
the job reaches only GitHub. Each adjusted finding keeps an `override` object:
the original score, the rules applied, per-CVE EPSS, percentile, KEV
`dateAdded` and LEV, the snapshot tag, and the SSVC decision points the data
supports (`exploitation: active` when on KEV; `automatable: yes` when a CVSS
vector is `AV:N/PR:N/UI:N`) for the DefectDojo import (#185). Re-running with
`feeds-ref` set to the snapshot date reproduces the row.

**LEV source.** NIST has not published LEV as a feed, so the composite computes
it from the mirror's dated EPSS snapshots with the CSWP 41 formula:
`LEV = 1 − ∏ (1 − EPSS(dᵢ) × wᵢ)` over dᵢ every 30 days from the oldest
snapshot to today, wᵢ = 1 for a full window and (days left)/30 for the last.
`dep-scan-app.yml` fetches the snapshots 30 and 60 days back. The mirror keeps
90 days, so LEV here is a lower bound over that window (the paper's LEV is
also a lower bound). With no older snapshot LEV is unknown: nothing is
raised on LEV and nothing is downgraded.

The SARIF uploaded to the Security tab keeps the tool's own scores; the job
summary lists every finding that moved and why.

## DefectDojo hand-off

The gate decides whether a pull request merges; DefectDojo (Step 25 Standard)
is where the findings wait to be fixed. One queue across repositories, a
deadline that starts at triage, and the same CVE from trivy, grype and
osv-scanner deduplicated. The `defectdojo-import` composite re-imports a
findings file with `POST /api/v2/reimport-scan/`; `dep-scan-app.yml`,
`secrets-scan.yml`, `sast-precommit.yml` and `sast-scan.yml` (#20) call it
behind `defectdojo: true`, and every new scan workflow does the same.

Only default-branch runs (push, schedule, dispatch) import. A pull request
scans a commit range or a changed tree, so its import would close findings
that are still open on the default branch.

| Setting | Value |
|---|---|
| Product / engagement / test | the repository name / `ci` / one test per tool and scanned directory, picked by scan type and `test-title` and created on first import (`auto_create_context`). `secrets-scan.yml` uses `TruffleHog`, `dep-scan-app.yml` uses `osv-scanner <directory>`; a new workflow picks its own title |
| Re-import | deduplicates against that test only; findings of that test missing from the new file are closed (`close_old_findings`): the **Fix** outcome. A closed finding that comes back is reactivated |
| Partial or empty file | never imported: the step is skipped when the scanner wrote no file, when osv-scanner found no package sources, and when `epss-override` is on but the override did not run (the raw file has other severities, and DefectDojo hashes OSV findings on severity). A file with zero results from a scan that ran is a real Fix of everything in the test |
| Severity | the file as the gate saw it: the `epss-kev-override` output when `epss-override` is on, so the queue carries the adjusted row and the `override` annotations |
| Environment | `production` or `staging` etc. as the DefectDojo environment and an `env:` tag |
| Not configured | `DEFECTDOJO_URL` or `DEFECTDOJO_TOKEN` unset: skipped with a summary line (a warning when only one is set) |
| Failure | a DefectDojo outage or a rejected token warns (`continue-on-error`) and does not fail the scan's check |
| Token | a DefectDojo API user that can create products in the `Sparkgeo` product type (`auto_create_context`) and nothing more; one user per product type at most. Keep the secrets in a GitHub environment limited to the default branch, so a branch workflow cannot read them |

**Root-cause tags.** Pass `tags` to the composite so one change can close
many findings, and order the fix queue by findings removed per change. The
two wired workflows do not pass tags yet: their findings carry only the
`env:` tag.

| Tag | Use for |
|---|---|
| `base-image:<digest>` | every container finding inherited from one base image |
| `iac-module:<path>` | every IaC finding from one shared module |
| `dependency:<name>` | every finding fixed by bumping one package |
| `chokepoint:<id>` | the permission, group or credential most attack paths run through (Step 40) |

**SLA.** DefectDojo counts SLA in whole days. `docs/defectdojo-sla-setup.sh`
creates two SLA configurations from the table above, "Sparkgeo production"
(critical 2 days, high 7, medium 30, low 90) and "Sparkgeo non-production"
(7, 30, 90, 90), and assigns one to each named product. Secrets have no row
there: they are hard-blocked in CI and rotated at once.

**Trends (#21).** One DefectDojo product per repository, all in the
`Sparkgeo` product type, with one `ci` engagement and one test per tool and
directory (CodeQL: one per language), as in the table above. The open-source views are enough; custom
dashboards are DefectDojo Pro and are not used:

| Question | Where in DefectDojo |
|---|---|
| Is one repository getting better? | the product's **Metrics** tab: open findings over time by severity (burndown), and findings opened and closed since a date |
| Which repositories carry the most? | **Metrics** menu, product type metrics for `Sparkgeo`: findings opened in a period, per product and severity |
| What is overdue? | the findings list sorted or filtered by SLA days; SLA-breach notifications to the people assigned to the product |
| What did a rule update add? | the test's import history: each re-import lists the findings it created, closed and reactivated. The weekly rescan (README, "SAST scheduled rescan") imports into the same tests as the push gate and adds no tag, so read the import dated by the rescan's run |

A weekly rescan keeps the trend lines moving when no code changes, and a
finding that a rule update adds shows up as new on that re-import, which
replaces SonarQube's "new issues since last version".

**Decision outcomes (#81).** Fix is recorded by the re-import that no longer
reports the finding. Mitigate, Monitor and Accept are DefectDojo risk
acceptances with the evidence note and an expiry; DefectDojo keeps
risk-accepted, false-positive and out-of-scope findings as they are on
re-import.

