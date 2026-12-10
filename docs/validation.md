# Continuous security validation

How a deployed control is proven to still work: the rules every emulation run follows, when a run is owed, how its result is read, and how a finding fixed by a control change is closed. This is the CI-facing part of SecOps plan Step 40; the workflows are tracked under issue #174 (`sigma-lint.yml` #177, `stratus-red-team.yml` #178). Findings from a run follow [CONTRIBUTING.md § Findings and SLAs](../CONTRIBUTING.md#findings-and-slas); the labels are in [`docs/findings-labels.md`](findings-labels.md).

## 1. Rules of engagement

Tick every line before the first run and keep the ticked list with the results. A run without it is not evidence.

- [ ] Written scope approved by the security owner: which accounts, hosts, and techniques; which are excluded and why
- [ ] MDR or MSSP vendor notified in advance (the run must not be triaged as a real incident)
- [ ] Change ticket raised for the run window
- [ ] Only the non-destructive, reversible subset of the technique library; anything that modifies, encrypts, or removes data or credentials runs in an isolated lab only
- [ ] A tested stop procedure: who stops the run, how, and how clean-up is confirmed
- [ ] Results classified Confidential: they are a map of what the controls miss. Artifact retention short; private repository only
- [ ] For cloud runs: a dedicated non-production account, listed in the workflow's `allowed-account-ids`, carrying the production guardrails (GuardDuty or equivalent, alert routing, SCPs). A clean result from a lab policy is not evidence

## 2. Scope rule

Emulate against the production policy set that covers the most assets, in every region and account, not a lab policy or one hand-picked agent. Third-party point-to-point links and acquired environments are in scope. Autonomous agents start from several entry points matching the segmentation, never one agent with reach everywhere.

A segment excluded from live testing (operational technology, a client-owned network, a system whose exploit cannot be run safely) is written down with the reason and is covered by the control decomposition in section 5 instead.

## 3. Trigger table

Runs are owed on signals, not on the calendar. The scheduled runs are the floor. The clock starts when the signal lands as a ticket. One signal is one run and one ticket, however many assets it touches.

| Tier | Trigger | Validate within | Method | Owner |
|---|---|---|---|---|
| **High** | New internet-facing asset or open port from the external attack-surface scan (#184); KEV listing or CISA advisory naming a product in the asset register (#187); major production release or infrastructure-as-code change on a high-value asset; new public API or material API change; threat-intelligence spike on a technique or actor targeting the sector; regulatory change | 72 hours | Atomic Red Team or Caldera technique set for the advisory's TTPs; Stratus Red Team for cloud changes (#178); `nuclei` and DAST for the new endpoint; for a CVE, its SigmaHQ `rules-emerging-threats` rule and its `nuclei-templates` check once published ([No exploit yet](#no-exploit-yet)); control decomposition where a live test is unsafe | Security owner |
| **Medium** | SIEM, EDR, WAF, or email-gateway rule or policy change; new control onboarded; pre-production deployment of a high-value service; MDR or vendor platform upgrade | 7 days | The rule's own test case (section 7) plus the techniques the control claims to cover; re-run of the last campaign against the changed control | Rule or control owner |
| **Low** | Routine maintenance, minor configuration change, non-production update | Next scheduled run | Scheduled weekly or monthly campaign | Security owner |

Open an issue from the [validation trigger template](templates/validation-trigger.yml) for every High or Medium signal, in a private repo only (section 1). The triager applies `validation:high` or `validation:medium` from the form's Tier field the same day; the clock runs from the issue's creation either way. At Baseline the High tier is run by hand when a KEV entry or an unknown asset names something in the register. The deadlines are the plan's proposed values until the first quarter of data calibrates them.

### No exploit yet

A High trigger for a CVE usually lands before a working exploit is public. The 72-hour clock does not wait for one:

1. The same day, run the post-exploitation techniques the advisory names under the production policy set, and confirm the matching rule fires. The section 1 rules of engagement apply as for any run: on a host in scope, non-destructive, with the stop procedure ready. Typical ones: the web or GIS server spawning a shell, a webshell written under the web root, a new outbound connection from the service.
2. Take detection content from SigmaHQ [`rules-emerging-threats`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats): rules for specific exploits, malware and actors, filed by year. Add the rule with its test case (section 7) and convert it with `sigma-cli` through `sigma-lint.yml` (#177), like any other rule. The rules are under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Keep the rule's `author` field, a link to the rule in SigmaHQ, and a line saying it is under DRL 1.1 with a link to the licence. Converted SIEM queries drop the YAML fields, so carry the author into the alert (its name or description): the licence requires alerts from a match to keep it.
3. When a [`nuclei-templates`](https://github.com/projectdiscovery/nuclei-templates) check for the CVE is published, run it against staging, and through the edge with [`dast-virtual-patch.yml`](../.github/workflows/dast-virtual-patch.yml) (#276) once a WAF rule is in place.
4. Until the patch ships or a control is recorded as prevented, the finding keeps its full Step 25 row, unless the control decomposition (section 5) records every layer as prevented or detected. If the patch cannot ship in time, the usual *Mitigate* is a tested virtual patch: an [OWASP CRS](https://coreruleset.org/) rule or a custom rule on [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) or [Coraza](https://coraza.io/), recorded as prevented by `dast-virtual-patch.yml`.

## 4. Reading a result

Record one outcome per technique:

| Outcome | Meaning | Counts toward coverage |
|---|---|---|
| **prevented** | The control blocked the action | Yes |
| **detected** | An alert reached a person inside the agreed window: 15 minutes for EDR, 1 hour for SIEM | Yes |
| **logged** | Evidence exists in a log but nobody was told | No. The cheapest gap to close: write the rule. Opens no finding; reported in the run summary |
| **missed** | Nothing | No. A ticket with `validation:miss`, `security-finding`, and `sla:high` |

Report the prevention rate and the detection rate separately. A control that logs but never alerts scores zero.

## 5. Control decomposition

The written *Mitigate* procedure for a high-value asset or a CVE that cannot be exploited live:

1. Split the exploitation technique into the layers in front of the asset: perimeter firewall, IPS or WAF, EDR on the host, SIEM rule
2. Test each layer in isolation with a payload or a sample, and record it as prevented or detected (section 4)
3. The finding is **Mitigated** only when every layer assumed to cover it is recorded as prevented or detected. One layer at logged or missed leaves the finding open at its original row
4. Attach the per-layer results to the ticket; the downgrade expires when the next run records any layer below the outcome it was credited with (prevented to anything less, or detected to logged or missed)

A WAF virtual patch is one such layer. [`dast-virtual-patch.yml`](../.github/workflows/dast-virtual-patch.yml) (#276) records it as prevented: the CVE's check matches the origin and is blocked at the edge. Run it daily while the ticket is open; it fails with `origin-not-vulnerable` once the patch lands, the signal to remove the rule. It is the one sanctioned exception to "active scans never target production": `edge-url` is the production endpoint, so follow these rules of engagement before the first run. The exception covers only a control GET and the single reviewed check (a `template-sha256`-bound template or a reviewed `payload-file`); `origin-url` is staging, never production with the WAF in detect-only mode.

## 6. Re-validation gate

A finding fixed by a configuration, rule, or control change closes only after the technique is re-run and recorded as **prevented** or **detected**. The re-run result is linked on the ticket before it is closed. Code fixes close on the merged PR plus a passing re-scan; they do not need an emulation run.

The same gate applies to a compensating control cited in a [security exception](templates/security-exception.yml): the control counts only with a *prevented* result attached.

With DefectDojo's Jira integration and its webhook on, moving the Jira issue into any status in the *Done* category marks the linked DefectDojo finding Inactive and Mitigated, and a mapped Resolution marks it Risk Accepted or False Positive ([DefectDojo Jira guide](https://docs.defectdojo.com/connectors/os_jira/os__jira_guide/), Jira Status Changes; #185). For a finding under this gate, an engineer moves the Jira issue to a "ready for re-validation" status in the *In Progress* category, never *Done*. Only the security owner moves it to *Done*, after the re-run result is linked.

A re-import by [`defectdojo-import`](../.github/actions/defectdojo-import/action.yml) with `close-old-findings` on (the default) also mitigates a finding the scanner no longer reports. For a finding under this gate that status is not the closure: the finding's issue, with the re-run result linked, is. The security owner closes the issue; reopen the DefectDojo finding if it was mitigated first.

## 7. Test-case schema

Every detection rule kept as code (Sigma, checked by `sigma-lint.yml`, #177; see [`sigma.md`](sigma.md) for the gate) has one test case that names the technique that must fire it. Without a test case the rule is unproven and the lint fails.

File: `<tests-dir>/<rule-id>.yml` (or `.yaml`)

```yaml
technique: T1136.003          # ATT&CK technique id the rule detects
source: stratus:aws.persistence.iam-create-admin-user
#   atomic:<test guid>        Atomic Red Team test, run by hand or by Invoke-AtomicRedTeam
#   stratus:<technique id>    Stratus Red Team technique, run by stratus-red-team.yml (#178)
#   manual                    Described in `steps`; run by a person
expect: detected              # detected or prevented; the outcome the next run must record
steps: |                      # manual sources only
  Create an IAM user with AdministratorAccess from a non-admin session.
```

`stratus-red-team.yml` reads `stratus:` sources to build its technique list. Its run summary, not the lint, reports a rule as stale when the last run did not record the test case's `expect` outcome. The lint checks that the test case exists and is well formed, and separately lists rules whose `modified` date is older than `stale-days` for review.
