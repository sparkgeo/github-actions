# Cost gate

Infracost turns every infrastructure pull request into a priced diff (SecOps plan Step 18, issue #91). The gate decides whether that diff may merge; the comment decides whether anyone notices. Both read the same Infracost JSON through [`gate.py`](../.github/actions/infracost/gate.py). The `infracost` composite and the reusable [`cost-diff-tofu.yml`](../.github/workflows/cost-diff-tofu.yml) call it for OpenTofu (issue #89); the CDK counterpart is #90. `gate.py` also runs on its own:

```bash
python3 -I .github/actions/infracost/gate.py --json infracost-diff.json \
  --max-monthly-increase 200 --max-percent-increase 10 --usage-file infracost-usage.yml
```

Exit codes: `0` passed or comment-only, `1` a threshold was exceeded, `2` the gate could not decide (missing or unreadable JSON, a missing or non-numeric `totalMonthlyCost` or `diffTotalMonthlyCost`, a `currency` other than USD, a project Infracost could not price, or a threshold that is not a number of 0 or more). The gate reads `infracost diff` output: `infracost breakdown` JSON has no past total to compare against. Exit 2 fails the job, so a broken Infracost run never passes as a $0 change. Outputs: `monthly-diff`, `monthly-total`, `percent-change` (`n/a` on a $0 base), `threshold`, `gate` (`passed`, `failed` or `comment-only`).

The thresholds are in USD and percent, not the CVSS-based `fail-on-severity` vocabulary of [`gate-policy.md`](gate-policy.md): a cost change is not a finding with a severity.

## Threshold semantics

| Input | Default | Rule |
|---|---|---|
| `max-monthly-increase` | `0` | USD. The job fails when `diffTotalMonthlyCost`, rounded to the cent, is positive and greater than this value. An increase equal to the cap passes. |
| `max-percent-increase` | `0` | Percent of `pastTotalMonthlyCost`. The job fails when the increase divided by the base total, rounded to one decimal, exceeds it. A base of $0 (or a null `pastTotalMonthlyCost`) with any increase counts as exceeded, because the ratio is undefined. |

- Both at `0` (or empty) is comment-only (Baseline tier): the diff is posted, nothing blocks. A negative value is an error, not a way to turn a cap off.
- Either set alone applies alone; both set means both must pass.
- Decreases and no-change diffs never fail, whatever the thresholds.
- The PR comment starts with one line stating the gate result and the thresholds applied (usage-file warnings follow it), for example `Cost gate: failed; threshold applied: max monthly increase $100.00 (exceeded); monthly change +$150.00 (+15.0%), new total $1,150.00/month.`
- Resources Infracost cannot price (`totalUnsupportedResources`) are not in the delta; the comment's own summary lists them.

## Recommended values

| Repository class | `max-monthly-increase` | `max-percent-increase` | Why |
|---|---|---|---|
| Client-billed infrastructure | 200 | 10 | Cost changes are passed on; a 10 % drift needs a conversation before merge |
| Internal platforms and shared services | 100 | 25 | Small absolute budgets, larger relative swings expected |
| Sandboxes, previews, demos | 0 | 0 | Comment-only; the environment is torn down anyway |

Set the thresholds in the caller's workflow, not in a repo config, so the values are visible in the same place as the gate.

## Exceptions

A change that must exceed the threshold (a migration, a planned capacity step, a client request) goes through the Step 25 exception process from [`findings-labels.md`](findings-labels.md): open the `security-exception` issue form (private repositories only; a public repository files it in the org's private security tracker), state the expected monthly delta and its end date, wait for the `exception-approved` label from a `@sparkgeo/security-team` member other than the requester, then merge with the gate raised for that pull request only (`max-monthly-increase` set in a workflow-dispatch input or a temporary caller change that references the exception issue). Exceptions are time-boxed to 90 days like every other finding exception; a permanent new baseline is a threshold change reviewed as code.

## `infracost-usage.yml` conventions

Usage-based resources (S3 storage and requests, data transfer, Lambda invocations, DynamoDB on-demand, CloudWatch logs, NAT gateway traffic) cost $0 in an estimate until usage is declared. The rules:

1. Every IaC repository that declares any of those resources carries an `infracost-usage.yml` at the repository root; `cost-diff-tofu.yml` reads it from the `usage-file` input (default `infracost-usage.yml`).
2. The values are reviewed like code. Add the file to the consuming repository's `CODEOWNERS`, owned by the same team that owns the IaC, so a usage change cannot merge without them.
3. Start from [`examples/infracost-usage.yml`](examples/infracost-usage.yml) and keep the comments: the next reader needs to know where a number came from.
4. When usage-based resources exist and the file is missing, the gate adds a warning to the PR comment and the step summary (`usage-based resources have no usage estimates`). The warning does not fail the job; a missing file in a repo that needs one is a review comment.

Local check of a usage file against a plan:

```bash
infracost breakdown --path plan.json --usage-file infracost-usage.yml --format table
```
