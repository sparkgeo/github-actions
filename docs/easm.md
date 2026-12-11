# External attack-surface scan

An attacker starts from the company name and finds whatever answers. The weekly scan (issue #184, SecOps plan Step 31 Standard) does the same thing first and reconciles the result against what we expect to be public. The difference is the finding: an internet-facing host that matches no register record and no known host is **High**, validated within 72 hours under the [trigger table](validation.md#3-trigger-table), and claimed or removed.

The engine is the [`easm`](../.github/actions/easm/action.yml) composite (scope check, pinned tools, targets, discovery, assessment, [`reconcile.py`](../.github/actions/easm/reconcile.py)). The schedule, the issues and the releases run from a **private** repository only: copy [`docs/examples/easm-scan.yml`](examples/easm-scan.yml) into the repo that runs the register roll-up. The results name unclaimed hosts, open ports and template matches, and a public repository's issues, releases, run logs and job summaries are readable by anyone. The workflow refuses to run in a public repository. `summary.md`, which also goes to the job summary, carries counts only; host names stay in the release files and the issues.

## Scope and authorisation

Scanning is active probing. The scope file (`easm/scope.json` in the private repo; format in [`docs/examples/easm-scope.json`](examples/easm-scope.json)) is the only list of what may be scanned. `reconcile.py targets` builds the target list and drops every host that is not a scoped domain or under one, and every excluded host, before any tool runs: register records and certificate-transparency names outside the scope are counted in a notice and never probed. Reconcile applies the same filter to every tool's output.

| Field | Rule |
|---|---|
| `domains[]` | Registered domains we own or operate. Each needs an `owner` and an `authorisation`: `owned` for Sparkgeo's own registrations; for client-delivered infrastructure we run, a reference to the client's written authorisation (ticket or document). A client's own domains and accounts stay out until that reference exists |
| `cidrs[]` | Public ranges we hold; same `owner` and `authorisation` fields |
| `known_hosts[]` | Internet-facing hosts the asset register cannot name (the register lists cloud resources from plan output, not DNS names it did not create); each with an `owner` |
| `exclude[]` | Lower-case hostnames never probed, whatever discovery finds |

`reconcile.py check-scope` runs first in the composite and in CI (`tests/easm/run.sh`, on the example scope). A missing file, a file without domains, an entry without owner or authorisation, a known host outside the domains or an exclude entry that is not a lower-case hostname fails the job. So does a domain that is not equal to or under the composite's `allowed-domains`, which the example passes from the `EASM_ALLOWED_DOMAINS` variable: a branch can edit the scope file, so the file alone cannot authorise a domain, and an empty allowlist fails.

After `dnsx`, `reconcile.py pin` keeps only hosts whose every A and AAAA address is public (no loopback, private, link-local, shared, multicast or reserved address) and appends them, with those addresses, to `/etc/hosts` for the rest of the step (restored after it; the runner needs passwordless `sudo`). httpx, naabu and nuclei read `/etc/hosts` before DNS, so a record that changes mid-scan cannot point them at the runner's network, and nuclei runs with `-lna`. Adding a client domain is a reviewed PR in the private repo that cites the authorisation.

## Runner and egress

The scanner connects to the hosts it discovers, so no egress allowlist applies and the example runs without harden-runner. The MDR (Step 12) and the WAF (Step 34) must know the scanner's address so the run is not triaged as an attack, and hosted runners have no fixed IP. Set the repository variable `EASM_RUNNER` to the label of a self-hosted runner (or a runner group behind a NAT) with a fixed egress IP, and record that IP and a named owner in the MDR and WAF allowlists. A scheduled run without `EASM_RUNNER` fails; a manual run can pass `allow-dynamic-ip` for a dry run. Keep the runner in a group that does not allow public repositories: a fork pull request in a public repo can target any runner label the repo can reach. The pinned tool builds are Linux amd64: the composite refuses other runners.

Upstream hosts the job reaches besides the targets: `github.com` and `release-assets.githubusercontent.com` (checksum-verified ProjectDiscovery binaries, the nuclei-templates clone checked against its commit, the register and the release), `pypi.org` and `files.pythonhosted.org` (`dnstwist`, installed into a venv with `--require-hashes`), `crt.sh` (certificate transparency), and the passive sources `subfinder` queries without API keys. nuclei runs with `-duc` (no engine or template download) and `-ni` (no out-of-band interactsh callbacks).

## Stages

| Stage | What | Tool |
|---|---|---|
| Targets | Scoped domains and known hosts; register DNS records and `exposure=public` resources (`asset-register-latest`, #116; the record's `identifier`, since `name` is the IaC label); every name certified under each domain (`crt.sh`); passive subdomains. Kept only under a scoped domain, minus `exclude` | `curl`, `subfinder`, `reconcile.py targets` |
| Discover | A, AAAA and CNAME resolution; HTTP on 80, 443, 8080, 8443 with title and technology; top 100 TCP ports (connect scan, rate-limited) | `dnsx`, `httpx`, `naabu` |
| Assess | Exposed panels, misconfigurations, HTTP takeovers and known CVEs, medium and above, rate-limited, from a pinned nuclei-templates commit | `nuclei` (`http/exposures`, `http/misconfiguration`, `http/takeovers`, `http/cves`) |
| Lookalike | Registered typo and homoglyph variants of each domain (Step 29) | `dnstwist --registered` |
| Reconcile | Join everything with the expected-public set; classify; record each tool's exit code and output size | [`reconcile.py`](../.github/actions/easm/reconcile.py) |
| Publish | `findings.json`, `unknown-assets.md`, `retired-candidates.md`, `public-assets.md`, `summary.md`, `SHA256SUMS` on `easm-latest` and `easm-YYYY-MM-DD` (26 dated tags kept), updated in place so a failed upload never removes the last release | `gh release` |
| Alert | One issue per finding, matched to the open issues by exact title; at most 25 new issues per run, the rest in one overflow issue | `gh` |

Each tool runs under its own timeout. A tool that fails or times out, or a run where no target answers, is **degraded**: `findings.json` lists why, the dated release is published, `easm-latest` keeps the last complete scan, and the publish job fails. An empty finding list from a degraded run is not a clean result.

## Findings

| Kind | Severity | Issue labels | Meaning |
|---|---|---|---|
| `unknown-asset` | High | `security-finding`, `sla:high`, `validation:high` | Answers from the internet under a scoped domain, matches no register record and no known host. Claim it (add to `known_hosts` with an owner, or declare it in IaC: a DNS record, or a resource tagged `exposure=public` whose stated identifier is the host name) or remove it |
| `takeover-candidate` | High | `security-finding`, `sla:high` | CNAME to a name that resolves to nothing (a released bucket, a deleted distribution) |
| `nuclei` | its own | `security-finding`, `sla:<severity>` | Template match on a live host |
| `lookalike-domain` | Medium | `security-finding`, `sla:medium` | A registered variant of a scoped domain; a takedown goes through the registrar |
| `retired-candidate` | informational | none | Expected public and in scope, but no longer resolves (dnsx writes no line for it); retire it from the register or `known_hosts` |

More than 3 unknown assets in one run (the composite's `unknown-threshold`) also opens an inventory-review issue: onboarding skipped the inventory somewhere. The count per run is the plan's "unknown internet-facing assets" KPI; it should trend to zero.

## Quarterly attestation

`public-assets.md` lists every host that answered in the run with its owner and open ports. The first run of each quarter that finds no `Public asset attestation YYYY-QN` issue opens it with that list (a failed run is picked up by the next one); the security owner reviews it, fixes ownership, and closes the issue as the attestation record. This is what CISA BOD 26-04 asks of federal agencies and what client questionnaires ask of us.

## Finding labels

The example uses the labels in [`docs/findings-labels.md`](findings-labels.md) (`security-finding`, `sla:*`, `validation:high`) and does not create them: create them in the private repo first. The inventory-review and attestation issues carry no label.

## Local run

```bash
python3 -I .github/actions/easm/reconcile.py check-scope --scope easm/scope.json --allowed-domains "example.com"
python3 -I .github/actions/easm/reconcile.py targets --scope easm/scope.json --register assets.json --hosts crtsh.txt --out targets.txt
python3 -I .github/actions/easm/reconcile.py reconcile --scope easm/scope.json --register assets.json --out-dir /tmp/easm \
  --dnsx dnsx.jsonl --httpx httpx.jsonl --naabu naabu.jsonl --nuclei nuclei.jsonl --dnstwist dnstwist.json
```

`tests/easm/run.sh` exercises the three commands against recorded discovery output in the shape the pinned tools write. Results are Confidential (Step 23): they are a map of what the controls miss.
