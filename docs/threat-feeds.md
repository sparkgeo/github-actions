# Threat feeds: reference, expiry policy, quality log, MISP graduation

The feeds mirrored daily by [`threat-feeds-mirror.yml`](../.github/workflows/threat-feeds-mirror.yml) and read by CI through the [`threat-feeds`](../.github/actions/threat-feeds/action.yml) composite (SecOps plan Step 27, parent #108, mirror #109). The snapshot format is documented in the README section "Threat Feeds". The #110 IOC check is live (`ioc-check`); The #80 likelihood override is live (`epss-kev-override`, rules in [gate-policy.md](gate-policy.md#likelihood-override-epss-kev-lev)). The #187 trigger ships as the `kev-trigger` composite, run from a private repo.

## Feed reference

| Feed | Source | Format and cadence | Licence and terms (verified 2026-10-07; abuse.ch re-read 2026-12-07) | What CI does with it | Consumer |
|---|---|---|---|---|---|
| CISA KEV | [cisa.gov feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | JSON; updated as CVEs are added, typically daily on US business days | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt): "You may use this data in any legal manner"; no attribution; no use of the CISA logo or DHS seal | A CVE on the list is Critical regardless of CVSS (`kev.json`, `meta.due_date`, `meta.ransomware`) | #80 |
| FIRST EPSS | [epss.empiricalsecurity.com](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) (where `epss.cyentia.com` redirects) | CSV, gzip; daily | No formal licence published. [FAQ](https://www.first.org/epss/faq): "EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products." Attribution recorded below | EPSS ≥ 0.10 uplifts a CVE to Critical (`epss.json`, `meta.epss`, `meta.percentile`) | #80 |
| ThreatFox | [abuse.ch API](https://threatfox.abuse.ch/api/) (`get_iocs`, last 7 days, `Auth-Key` header) | JSON; mirrored daily, only when the `ABUSECH_AUTH_KEY` secret is set | abuse.ch [Terms of Use](https://abuse.ch/terms-of-use/), see "abuse.ch terms" below | C2 IPs, domains and URLs matched against IaC, Dockerfiles, Helm values and dependency sources (`threatfox.json`; hashes skipped) | #110 |
| Feodo Tracker | [abuse.ch blocklist](https://feodotracker.abuse.ch/downloads/ipblocklist.json) | JSON; generated every 5 minutes; mirrored daily | CC0 for commercial and non-commercial use: the blocklist page, and §3.4 of the platform Terms of Use below | Botnet C2 IPs (`feodo.json`); the export lists only recently active servers, so it can be empty after expiry | #110 |
| URLhaus | [abuse.ch authenticated export](https://urlhaus.abuse.ch/api/) (`recent.csv`, Auth-Key in the path) | CSV; mirrored daily, only when the `ABUSECH_AUTH_KEY` secret is set | [API page](https://urlhaus.abuse.ch/api/): "available free of charge under the fair use principles"; platform Terms of Use below | Malware distribution URLs matched against download and dependency sources (`urlhaus.json`) | #110 |
| CISA advisories (CSAF) | [cisagov/CSAF](https://github.com/cisagov/CSAF), TLP:WHITE sets `IT`, `OT` (ICS) and `VA` | CSAF 2.0 JSON per advisory, listed in each set's `changes.csv`; the mirror fetches the files changed in the last 30 days (`changes.csv` holds each file's last change), daily. Each file must carry a good detached signature (`<file>.asc`) by CISA's CSAF signing key, pinned in `.github/actions/threat-feeds/cisa-csaf-signing-key.asc` (fingerprint `144AED0A57BE7D4AE835D9D8CAC5AC4F74164B17`, from CISA's provider metadata and its published key, #313). A document whose `document.tracking.id` does not match its file name gets a warning, because CISA misnames some files (`va-26-342-02.json` holds `VA-26-341-02`); entries take their id from the document. Any document that fails the signature check fails the `advisories` feed, so the mirror's failure issue opens: a bad signature means tampering, a CISA key rotation or a CISA error, and each needs a person. The one exception is a file listed, by path and the SHA-256 of its exact bytes, in `.github/actions/threat-feeds/csaf-known-bad.txt` after a reviewed PR showed a CISA error (#332): it is left out of the feed with a warning, and any change to its bytes brings the check back. The cisa.gov RSS refuses automated clients (HTTP 403, #288) | US government work, public domain (CISA site terms); no attribution required | One entry per advisory (`advisories.json`, type `advisory`, value the cisa.gov page or else the CSAF file, `meta.id`, `meta.title`, `meta.cves`, `meta.products` from the product tree); matched by title and product names against the kev-trigger product list. Joint threat-actor advisories and KEV alerts are not in CSAF; KEV additions come from the KEV feed | #187, #288 |
| CISA Vulnrichment | [cisagov/vulnrichment](https://github.com/cisagov/vulnrichment) (raw record per CVE, fetched only for KEV entries added in the last 30 days) | CVE JSON 5 records; mirrored daily | [CC0 1.0](https://github.com/cisagov/vulnrichment/blob/develop/LICENSE) | SSVC decision points per CVE (`vulnrichment.json`, `meta.exploitation`, `meta.automatable`, `meta.technical_impact`, highest `meta.cvss`); the two values CVSS does not carry, for the Step 25 asset-context modifier and the forensic-triage pairing | #187, #80 |

Already consumed without the mirror: OSV.dev (behind `osv-scanner`, #5, includes `ossf/malicious-packages`) and the GitHub Advisory Database (behind `dependency-review` and `zizmor`). deps.dev and the OpenSSF Scorecard API (#111) are per-package queries, not feeds; their hosts belong to that job only.

### abuse.ch terms

The three abuse.ch feeds share one [Terms of Use](https://abuse.ch/terms-of-use/) (effective 2025-11-04, last updated 2026-10-21). What it says, as read on 2026-12-07:

- §2.1: access is only for "Authenticated Users", who complete authentication at `auth.abuse.ch`. Since 2026-10-21 the ThreatFox and URLhaus exports need an Auth-Key (the anonymous URLs return 410), so the mirror fetches those two only when the `ABUSECH_AUTH_KEY` secret is set (#153). The Feodo Tracker blocklist still downloads without one.
- §3.1–3.2: "Authenticated Users may access the Platforms for not-for-profit purposes, subject to usage limitations", with Query and Export Volume Limits "reasonably expected for non-commercial or non-profit purposes".
- §3.4: "Feodo Tracker, SSL Blacklist and YARAify are all currently free to use without limitations according to Creative Commons principles (CC0) for both commercial and non-commercial purposes."
- §4.1: use of ThreatFox, URLhaus and MalwareBazaar "by companies, networks, or individuals with commercial or for- profit needs may require a paid subscription, which will be managed by Spamhaus". §4.2 offers free use to commercial users who contribute data, after six paid months and a review.
- §7.3: you may not "copy, adapt, alter, translate, modify or make derivative works based on the Platforms" without the express consent of abuse.ch and/or Spamhaus. The terms do not say whether that covers the data or only the platforms themselves.

Sparkgeo is a for-profit company. The mirror downloads each feed once a day. It also publishes the normalised data, which arguably counts as a derivative work, as assets on public releases of this public repository. So it redistributes the data as well as using it. Feodo Tracker is CC0 under §3.4 and needs no answer. For ThreatFox and URLhaus, the `ABUSECH_AUTH_KEY` secret stays unset and neither is mirrored until both questions below are answered. Both are tracked in #108 and must be settled before #110 uses those two feeds:

1. Ask Spamhaus whether defensive use by a for-profit company at one export per feed per day needs a subscription (§4.1), and record the answer here. If a subscription is required and declined, ThreatFox and URLhaus stay out of the mirror; KEV, EPSS and Feodo are unaffected.
2. Ask for consent to republish the normalised data as public release assets (§7.3). If it is refused, keep ThreatFox and URLhaus out of the public snapshot, for example by publishing them to a private repository that the composite reads with a token.

When both answers allow it: register an abuse.ch account for the mirror, store its Auth-Key as the `ABUSECH_AUTH_KEY` repository secret, and run the mirror once with `workflow_dispatch` on `main`.

### Attribution

Where feed data appears in a PR comment, job summary, SARIF result or report, the consumer prints the source. The #110 IOC check prints the abuse.ch line under its report; the #80 override prints the KEV and EPSS lines under its job summary:

- KEV: `Source: CISA Known Exploited Vulnerabilities catalog (CC0 1.0)`
- EPSS: `EPSS scores by the FIRST EPSS SIG (https://www.first.org/epss/), generated by Empirical Security`
- ThreatFox, Feodo Tracker, URLhaus: `Source: abuse.ch <feed name>`

## Signals: KEV and advisory triggers

The feeds above also drive a trigger, not only a gate. SecOps plan Step 27 Standard: a KEV entry or CISA advisory naming a product in the inventory is a High-tier trigger in the Step 40 table, validated within 72 hours (#187).

**Private repos only.** The product list says which products Sparkgeo runs and which are internet-facing, and each match says an exploited CVE hits one of them. That is the map docs/validation.md classifies as Confidential, and this repo is public, including its issues, run logs and job summaries. So this repo ships the engine, the [`kev-trigger`](../.github/actions/kev-trigger/action.yml) composite, and a private repo (the org's security tracker) runs it: copy [`docs/examples/kev-trigger.yml`](examples/kev-trigger.yml) there, with the product list beside it.

What the example workflow does, daily after the mirror:

1. Reads `kev.json`, `advisories.json` and `vulnrichment.json` through the `threat-feeds` composite and keeps the entries added inside the window (7 days by default, at most 30, the span the mirror fetches Vulnrichment for).
2. Matches them against the product list (format: [`docs/examples/kev-trigger-products.json`](examples/kev-trigger-products.json)): the products you run that an asset register cannot name, because a register lists cloud resources, not the software on them. `match` entries are case-insensitive whole words or phrases (`netscal` does not match NetScaler) tested against the KEV vendor, product and vulnerability name and against advisory titles. When an asset register is given and has a record for any of the product's repos, it decides `exposure` (public if any record is public) and adds owners; otherwise the product entry's `exposure` applies.
   **SBOM components** (optional, #324). When the tracker has a GitHub App (`contents: read` only), the workflow downloads the `*.cyclonedx.json` and `*.spdx.json` assets of the latest release of every repo the App is installed on, into `sboms-dir/<owner>/<repo>/`. A new KEV entry then also matches a component when Vulnrichment's `affected[].packageName` equals the component name, its purl name or its Maven `group:artifact`; or when a CPE `vendor:product` in Vulnrichment equals the component's; or, failing both, when the KEV `product` is a whole word in the component name (`postgresql` matches `postgresql`, not `postgresql-jdbc`; a `product` of "Multiple Products" matches nothing). A hit adds the repo and its register owners to the match; a public register record on it makes the match public, but an SBOM repo never lowers the exposure the product entry or its own repos give. A KEV entry that hits only SBOMs still opens an issue, under the KEV product name, with exposure `unknown` unless the register knows every hit repo, and its body says so: if the hit is real, add the product to the product list under that name, so later matches keep the same title; if not, close the issue as not affected. Every issue lists up to 50 SBOM hits (repo, component, version, and whether by package, CPE or name) and says how many more there are. CPEs are read in both the 2.3 and the 2.2 URI form. A repo whose download fails is named in a warning and counted in the job summary; the step fails only when every download fails. An SBOM file that is not CycloneDX or SPDX JSON is skipped with a counted warning.
3. Opens one issue per match, titled `[validation] <CVE>: <product>`, with `validation:high`, `security-finding` and `sla:critical` (KEV) or `sla:high` (advisory), the 72-hour deadline, the SSVC values, and every section of the [validation-trigger form](templates/validation-trigger.yml), Closure included. A KEV entry on a publicly exposed product with total technical impact, or with CISA's `forensicTriage` flag, also gets `forensic-triage` and the BOD 26-04 sequence in the body (scope 0–2 h, preserve 2–24 h before patching, contain 6–24 h). The composite writes the title, labels and body (tested in `tests/kev-trigger/run.sh`); the workflow only calls `gh`.
4. Never opens a second issue with the same title, open or closed. If a later snapshot makes an existing match meet the forensic-triage rule, it adds the label and one comment.

The job summary and log carry counts only. The labels must already exist (the script in [`docs/findings-labels.md`](findings-labels.md)); the workflow does not create or change them. Only the default branch opens issues.

**Runbook.** A failed run names each match it could not file; rerun it from **Actions → KEV Trigger → Run workflow** on the default branch. A count of new KEV entries with no product match is the prompt to review the product list: the per-entry list is in the run's `matches.json` (`unmatched_kev`). To catch up after missed runs, dispatch with a larger `window-days`; existing issues are not duplicated. The first run fails until the mirror has published a snapshot that holds `advisories.json` and `vulnrichment.json`.

Not done yet: opening the issue in the product's own repository (the issues stay in the private tracker). SBOM matching covers only repos whose releases carry SBOMs: `sbom-generate.yml` attaches them in repos that call it on `release` events. Vulnrichment package names and CPEs exist only for the last 30 days of KEV, so older entries match by product name alone.

## IOC expiry policy

Implemented in [`normalize.py`](../.github/actions/threat-feeds/normalize.py) (`EXPIRY_DAYS`). The mirror drops expired entries before publishing and reports them as `dropped_count`. One exception: when a feed fails, the mirror keeps the previous day's file, whose entries were aged against that day's clock. The composite warns when a requested feed's `fetched_at` is older than its `max-age-days` input (default 3).

| Type | Expiry | Clock starts at | Rationale (plan Step 27, IOC Lifecycle Policy) |
|---|---|---|---|
| `ip` | 30 days | `last_seen` if the feed has it, else `first_seen` | IPs are reused or reassigned quickly; staleness risk is high. A C2 IP today may be a CDN node in 90 days |
| `url` | 60 days | same | URL paths change; the domain may persist but the path becomes a 404 |
| `domain` | 90 days | same | Domains persist longer than IPs but still rotate |
| `cve` | never | n/a | A KEV entry or an EPSS score describes a vulnerability, not infrastructure; it stays true |
| `advisory` | 90 days | first CISA publication (the "CISA Republication" revision of a republished vendor advisory, else `initial_release_date`) | An advisory older than a quarter has either been actioned or superseded by the KEV entry it announced |

**Changing a value.** Edit `EXPIRY_DAYS`, update the expected `expires_at` dates in `tests/threat-feeds/run.sh`, and record the reason in the quality log below. Longer windows are the usual temptation after a missed match; resist them unless the log shows the indicator was still live when it expired. A longer window raises the false-positive rate on every consuming PR (a reassigned IP in a security group rule becomes a blocking finding), and the plan's numbers already err on the side of keeping an indicator too long rather than too short.

**Entries with no date.** Kept, never expired. None of the current feeds omit dates; if one starts to, the mirror's day-over-day drop check will not catch it, so review `dropped_count: 0` on a feed that previously expired entries.

## Quality log: true positives per feed

The plan's rule: "Measure each feed's true positive rate against your environment before keeping it." Recorded here quarterly from the consuming workflows' findings (#110 annotations, #80 uplifts), with the two decision rules below applied at the end of each quarter.

| Quarter | Feed | Matches in Sparkgeo repos | True positives | Noise rate | Decision |
|---|---|---|---|---|---|
| 2026 Q4 | CISA KEV | | | | first quarter; no decision |
| 2026 Q4 | EPSS | | | | first quarter; no decision |
| 2026 Q4 | ThreatFox | | | | first quarter; no decision |
| 2026 Q4 | Feodo Tracker | | | | first quarter; no decision |
| 2026 Q4 | URLhaus | | | | first quarter; no decision |
| 2026 Q4 | CISA advisories | | | | first quarter; no decision |
| 2026 Q4 | Vulnrichment | | | | first quarter; no decision (consumed as SSVC values, not as indicators) |

A match is a finding emitted by a consumer. A true positive is a match that was a real indicator in the repo (not a reassigned IP, a sinkhole, a documentation example or a test fixture). Noise rate is `1 - true positives / matches`.

Decision rules:

- **Zero true positives over two consecutive quarters: drop the feed** from the mirror. Keep its rows here and add one with the decision `dropped`, so the history the MISP criteria rely on survives. A feed that never matches costs a download and a false-positive risk for nothing.
- **Noise rate above 50 percent in a quarter: demote the feed to advisory** in every consumer (remove its categories from `block-on` defaults in #110) until a quarter shows it below 20 percent.
- **Adding an indicator feed** needs a quarter of advisory-only results recorded here first (the CISA advisories and Vulnrichment feed the #187 trigger, not indicator matching). A few curated feeds beat twenty noisy ones (plan Step 27, feed quality note).

## Graduation to MISP (plan Standard tier)

The mirror is the Baseline-tier answer: raw feeds, one normalisation step, no platform. The plan's Standard tier deploys MISP (ingestion, deduplication, scoring, distribution to a SIEM). Graduate when both hold:

1. A SIEM exists (plan Step 9) that can receive indicators from MISP; without a receiver a TIP distributes to nothing.
2. A named owner reviews new IOCs and false positives weekly (2–4 hours a week per the plan). The quality log above has been kept for at least two quarters, so the owner starts with evidence, not guesses.

Before either, the criterion that matters first is the quarterly emulation plan: each quarter, one actor or campaign that targets our sector is turned into an emulation plan under #174. A MISP or OpenCTI deployment earns its upkeep when it feeds those plans, so record each quarter's actor and plan link in the quality log's Decision column for that quarter.

When met: MISP ingests the feeds through its own feed connectors, and the mirror's snapshot can become one more MISP input (the envelope is not a MISP format, so this needs a small converter or MISP's freetext import of the `value` column). Consuming workflows keep reading the mirror; nothing in CI changes. The expiry and scoring policy moves into MISP, and this file records that the mirror's `EXPIRY_DAYS` mirrors MISP's decay model rather than defining it. If MISP later publishes a curated set that outperforms the raw feeds in the quality log, the mirror switches its sources to MISP's export and the composite contract stays the same.

## Consumers

The inputs named below (`epss-threshold`, `feeds-ref`, `block-on`) belong to the consumer workflows (#80 planned, #110 live), not to the `threat-feeds` composite, whose inputs are `feeds`, `ref`, `repository`, `token` and `max-age-days`.

| Consumer | Feeds | How |
|---|---|---|
| #80 EPSS/KEV/LEV override ([`dep-scan-app.yml`](../.github/workflows/dep-scan-app.yml) `epss-override`, live) | `kev`, `epss` | `threat-feeds` with `feeds: kev,epss`, plus the dated `epss.json` from 30 and 60 days earlier for LEV; uplift to Critical when the CVE is in `kev.json`, has `meta.epss >= 0.10` (input `epss-threshold`) or LEV >= 0.5; optional downgrade. Each adjusted finding records the EPSS score, KEV `first_seen`, LEV and the dated snapshot tag. Rules: [gate-policy.md](gate-policy.md#likelihood-override-epss-kev-lev) |
| #110 IOC check ([`ioc-check.yml`](../.github/workflows/ioc-check.yml), live) | `feodo` by default; `threatfox`, `urlhaus` through the `feeds` input once `ABUSECH_AUTH_KEY` is set | `threat-feeds` with the `feeds-ref` input passed through as `ref`; indicator categories map to `block-on`: `c2-ip` (ThreatFox `ip`, Feodo), `c2-domain` (ThreatFox `domain`), `malware-url` (ThreatFox `url`, URLhaus). Default is advisory (empty `block-on`) until the quality log supports blocking |
| #111 dependency reputation | none | live per-package queries to deps.dev and the Scorecard API; not feed data, so outside the mirror rule |

Rule for new consumers (CONTRIBUTING, workflow authoring checklist): any workflow that needs external intelligence reads it from the mirror through the composite. No workflow fetches a feed host directly; only the mirror job may reach them. Reviewers enforce this today: every harden-runner step runs in audit mode, so nothing blocks a direct fetch until egress block mode and the per-job allowlist document arrive with #83 (#139). The mirror's hosts are listed in a comment at its harden-runner step.
