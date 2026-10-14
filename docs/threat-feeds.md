# Threat feeds: reference, expiry policy, quality log, MISP graduation

The feeds mirrored daily by [`threat-feeds-mirror.yml`](../.github/workflows/threat-feeds-mirror.yml) and read by CI through the [`threat-feeds`](../.github/actions/threat-feeds/action.yml) composite (SecOps plan Step 27, parent #108, mirror #109). The snapshot format is documented in the README section "Threat Feeds". The consumers #80 and #110 are planned; this file records what they will do. #187 (`kev-trigger.yml`) is live.

## Feed reference

| Feed | Source | Format and cadence | Licence and terms (verified 2026-10-07; abuse.ch re-read 2026-12-07) | What CI does with it | Consumer |
|---|---|---|---|---|---|
| CISA KEV | [cisa.gov feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | JSON; updated as CVEs are added, typically daily on US business days | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt): "You may use this data in any legal manner"; no attribution; no use of the CISA logo or DHS seal | A CVE on the list is Critical regardless of CVSS (`kev.json`, `meta.due_date`, `meta.ransomware`) | #80 |
| FIRST EPSS | [epss.empiricalsecurity.com](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) (where `epss.cyentia.com` redirects) | CSV, gzip; daily | No formal licence published. [FAQ](https://www.first.org/epss/faq): "EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products." Attribution recorded below | EPSS ≥ 0.10 uplifts a CVE to Critical (`epss.json`, `meta.epss`, `meta.percentile`) | #80 |
| ThreatFox | [abuse.ch API](https://threatfox.abuse.ch/api/) (`get_iocs`, last 7 days, `Auth-Key` header) | JSON; mirrored daily, only when the `ABUSECH_AUTH_KEY` secret is set | abuse.ch [Terms of Use](https://abuse.ch/terms-of-use/), see "abuse.ch terms" below | C2 IPs, domains and URLs matched against IaC, Dockerfiles, Helm values and dependency sources (`threatfox.json`; hashes skipped) | #110 |
| Feodo Tracker | [abuse.ch blocklist](https://feodotracker.abuse.ch/downloads/ipblocklist.json) | JSON; generated every 5 minutes; mirrored daily | CC0 for commercial and non-commercial use: the blocklist page, and §3.4 of the platform Terms of Use below | Botnet C2 IPs (`feodo.json`); the export lists only recently active servers, so it can be empty after expiry | #110 |
| URLhaus | [abuse.ch authenticated export](https://urlhaus.abuse.ch/api/) (`recent.csv`, Auth-Key in the path) | CSV; mirrored daily, only when the `ABUSECH_AUTH_KEY` secret is set | [API page](https://urlhaus.abuse.ch/api/): "available free of charge under the fair use principles"; platform Terms of Use below | Malware distribution URLs matched against download and dependency sources (`urlhaus.json`) | #110 |
| CISA cybersecurity advisories | [cisa.gov RSS](https://www.cisa.gov/cybersecurity-advisories/all.xml) | RSS; updated as advisories publish; mirrored daily | US government work, public domain (CISA site terms); no attribution required | One entry per advisory (`advisories.json`, type `advisory`, `meta.title`, `meta.cves` pulled from the title and body); matched by title against `policies/threat-intel/products.json` | #187 |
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

Where feed data appears in a PR comment, job summary, SARIF result or report, the consumer prints the source. No consumer exists yet; #80 and #110 will print these strings:

- KEV: `Source: CISA Known Exploited Vulnerabilities catalog (CC0 1.0)`
- EPSS: `EPSS scores by the FIRST EPSS SIG (https://www.first.org/epss/), generated by Empirical Security`
- ThreatFox, Feodo Tracker, URLhaus: `Source: abuse.ch <feed name>`

## Signals: KEV and advisory triggers

The feeds above also drive a trigger, not only a gate. SecOps plan Step 27 Standard: a KEV entry or CISA advisory naming a product in the inventory is a High-tier trigger in the Step 40 table, validated within 72 hours. [`kev-trigger.yml`](../.github/workflows/kev-trigger.yml) runs daily after the mirror (#187):

1. Reads `kev.json`, `advisories.json` and `vulnrichment.json` through the composite and keeps the entries added inside the window (7 days by default; the issue search deduplicates, so a longer window only costs comments).
2. Matches them against [`policies/threat-intel/products.json`](../policies/threat-intel/products.json): the products Sparkgeo runs that the asset register cannot name, because the register lists cloud resources, not the software on them. `match` entries are case-insensitive substrings tested against the KEV vendor, product and vulnerability name and against advisory titles. The register (`asset-register-latest`, #116), when published, supplies the `exposure` tag and the owners of each product's repositories; the product entry is the fallback.
3. Opens one issue per match in this repo, titled `[validation] <CVE>: <product>`, with `validation:high`, `security-finding` and `sla:critical` (KEV) or `sla:high` (advisory), the 72-hour deadline, the SSVC values, and the sections of the validation-trigger form. A KEV entry on a publicly exposed product with total technical impact, or with CISA's `forensicTriage` flag, also gets `forensic-triage` and the BOD 26-04 sequence in the body (scope 0–2 h, preserve 2–24 h before patching, contain 6–24 h).
4. Lists in the job summary the new KEV entries that matched nothing, which is the prompt to check whether `products.json` is complete.

Routing each issue to the product's own repository needs an org App token with `issues: write` there (`KEV_TRIGGER_APP_ID`, `KEV_TRIGGER_APP_PRIVATE_KEY`); until that exists the issue names the repositories instead. SBOM component matching (purl against the CVE's affected packages) waits for #62 to publish SBOMs as release assets rather than workflow artifacts.

## IOC expiry policy

Implemented in [`normalize.py`](../.github/actions/threat-feeds/normalize.py) (`EXPIRY_DAYS`). The mirror drops expired entries before publishing and reports them as `dropped_count`. One exception: when a feed fails, the mirror keeps the previous day's file, whose entries were aged against that day's clock. The composite warns when a requested feed's `fetched_at` is older than its `max-age-days` input (default 3).

| Type | Expiry | Clock starts at | Rationale (plan Step 27, IOC Lifecycle Policy) |
|---|---|---|---|
| `ip` | 30 days | `last_seen` if the feed has it, else `first_seen` | IPs are reused or reassigned quickly; staleness risk is high. A C2 IP today may be a CDN node in 90 days |
| `url` | 60 days | same | URL paths change; the domain may persist but the path becomes a 404 |
| `domain` | 90 days | same | Domains persist longer than IPs but still rotate |
| `cve` | never | n/a | A KEV entry or an EPSS score describes a vulnerability, not infrastructure; it stays true |
| `advisory` | 90 days | `pubDate` | An advisory older than a quarter has either been actioned or superseded by the KEV entry it announced |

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

## Consumers (planned)

None of these consumers exist yet. The inputs named below (`epss-threshold`, `feeds-ref`, `block-on`) belong to the planned #80 and #110 workflows, not to the `threat-feeds` composite, whose inputs are `feeds`, `ref`, `repository`, `token` and `max-age-days`.

| Consumer | Feeds | How |
|---|---|---|
| #80 EPSS and KEV override | `kev`, `epss` | `threat-feeds` with `feeds: kev,epss`; uplift to Critical when the CVE is in `kev.json` or has `meta.epss >= 0.10` (input `epss-threshold`); annotate with the EPSS score and KEV `first_seen` |
| #110 IOC check | `threatfox`, `feodo`, `urlhaus` (the first and last only once `ABUSECH_AUTH_KEY` is set) | `threat-feeds` with the `feeds-ref` input passed through as `ref`; indicator categories map to `block-on`: `c2-ip` (ThreatFox `ip`, Feodo), `c2-domain` (ThreatFox `domain`), `malware-url` (ThreatFox `url`, URLhaus). Default is advisory (empty `block-on`) until the quality log supports blocking |
| #111 dependency reputation | none | live per-package queries to deps.dev and the Scorecard API; not feed data, so outside the mirror rule |

Rule for new consumers (CONTRIBUTING, workflow authoring checklist): any workflow that needs external intelligence reads it from the mirror through the composite. No workflow fetches a feed host directly; only the mirror job may reach them. Reviewers enforce this today: every harden-runner step runs in audit mode, so nothing blocks a direct fetch until egress block mode and the per-job allowlist document arrive with #83 (#139). The mirror's hosts are listed in a comment at its harden-runner step.
