# Serverless scan

`serverless-scan.yml` is the PR gate for Lambda stacks (issue #183, SecOps plan Step 17 Standard): one least-privilege role per function, deployment packages and layers scanned for known vulnerabilities, function logs in a declared group with retention, and a dead-letter queue for asynchronous failures. `iac-scan.yml` checks the template against the general checkov set; this workflow adds what the general set does not see, the zip and the role sharing.

## Usage

CDK, SAM or CloudFormation: scan the synthesized templates.

```yaml
jobs:
  serverless:
    permissions:
      contents: read
      security-events: write  # drop when sarif-upload: false
    uses: sparkgeo/github-actions/.github/workflows/serverless-scan.yml@<SHA>
    with:
      directory: cdk.out          # synthesized templates (.aws-sam/build for SAM)
      framework: cloudformation
      template-path: cdk.out      # templates for the shared-role check
      actions-ref: <SHA>          # same SHA as above
```

Terraform or OpenTofu: scan the configuration and point `package-glob` at the zips it deploys.

```yaml
    with:
      directory: infra
      framework: terraform
      package-glob: dist/*.zip
      actions-ref: <SHA>
```

Build the stack before the job (`sam build`, `cdk synth`, `serverless package`, or your own zip step) so the packages exist. The job unpacks every zip that `package-glob` matches and copies every matching directory (`cdk.out/asset.*`, `.aws-sam/build/*`); a file that is neither is skipped. Without a matching package the job says so and runs the policy checks only.

| Input | Default | Meaning |
|---|---|---|
| `directory` | `.` | IaC to scan with checkov |
| `framework` | `terraform` | `terraform`, or `cloudformation` for SAM, CloudFormation and `cdk.out` |
| `template-path` | empty | Template file or directory for the shared-role check; empty skips it |
| `package-glob` | `dist/*.zip,.serverless/*.zip,cdk.out/asset.*,.aws-sam/build/*` | Comma-separated globs for packages and layers |
| `fail-on-severity` | `critical` | Package gate threshold (`docs/gate-policy.md`) |
| `policy-fail-on-severity` | `high` | checkov gate threshold |
| `require-per-function-role` | `true` | Run `SPK_SLS_1` and fail on a shared role |
| `require-log-retention` | `true` | Run `SPK_SLS_3` and `CKV_AWS_66` |
| `trivy-version`, `trivy-sha256` | `0.75.0`, empty | Change both together; empty sha256 uses the hash recorded for the default version |
| `sarif-upload` | `true` | Upload SARIF (categories `serverless-packages` and `checkov-serverless-<directory>`) |
| `runs-on`, `actions-ref` | Blacksmith x64, required | Runner label (x64 only); `actions-ref` is required: the 40-character commit SHA, same as the workflow pin |

Outputs: `package-vulnerabilities` and `package-max-severity` (empty when no package matched), `policy-findings`, and `shared-roles` (empty when `template-path` is empty).

## What is checked

| Check | Where | Meaning |
|---|---|---|
| `SPK_SLS_1` | `policies/serverless/spk_sls_1.py` | The function's own `role` / `Role` references a role declared in the same configuration (`aws_iam_role.<name>.arn`, or `Fn::GetAtt` `<id>.Arn` of an `AWS::IAM::Role` in the same template), not a hand-made ARN string. A `Ref` (a Parameter's ARN from outside the template) or the `Arn` of another resource type fails. A SAM function without `Role` passes: SAM creates one role per function. A role shared by several functions is caught by `serverless-roles.py` over CloudFormation, SAM and CDK templates (`template-path`, JSON or YAML), one error per shared role. Terraform has no shared-role check yet |
| `CKV_AWS_287` to `CKV_AWS_290`, `CKV_AWS_355`, `CKV_AWS_356`, `CKV_AWS_286`, `CKV_AWS_274` (Terraform); `CKV_AWS_107` to `CKV_AWS_111` (CloudFormation) | checkov built-ins | No wildcard actions or resources, no privilege escalation, no credential exposure, and (Terraform) no `AdministratorAccess` attached. The CloudFormation checks read `AWS::IAM::*` resources only: inline `Policies` on a SAM function and AWS-managed ARNs in `ManagedPolicyArns` are not checked, so review them by hand |
| `SPK_SLS_3` | `policies/serverless/spk_sls_3.yaml` | The function logs to a declared log group (`logging_config` / `LoggingConfig`) instead of the unlimited default group Lambda creates on first invocation |
| `CKV_AWS_66` | checkov built-in | The log group sets `retention_in_days` / `RetentionInDays` (plan Step 9) |
| `CKV_AWS_116` | checkov built-in | Dead-letter queue configured (the issue's `SPK_SLS_4`) |
| `CKV_AWS_115`, `CKV_AWS_45`, `CKV_AWS_173` | checkov built-ins | Concurrency limit; no hard-coded secrets in the environment; environment encrypted with a CMK |
| Packages | `trivy` composite: `trivy rootfs --scanners vuln` over every unpacked package and layer | Vulnerabilities in installed dependencies (`*.dist-info`, `*.egg-info`, `node_modules`, jars); one annotation per package, fails at or above `fail-on-severity` |

`require-per-function-role: false` drops `SPK_SLS_1` and the shared-role failure; `require-log-retention: false` drops `SPK_SLS_3` and `CKV_AWS_66`. The checkov gate follows `policy-fail-on-severity`. checkov without a Prisma Cloud API key gives every finding severity `high`, so the default fails on any finding. The package gate follows `fail-on-severity`.

## Not automated

- **IAM Access Analyzer policy generation**: generate the least-privilege policy per function from CloudTrail in the console or with `aws accessanalyzer start-policy-generation`, then commit it. The checks above verify the result, not the generation.
- **Handler-boundary input validation**: event-source payloads are validated in code; a review item, not a scan.
- **GCP Cloud Functions and Azure Functions**: no fixtures yet; the policies name AWS resource types only. Add the equivalents when the first such repository appears.

## Local run

```bash
CHECKS="$(grep -oE '^CKV[A-Z0-9_]*' policies/serverless/checks.txt | paste -sd, -),SPK_SLS_1,SPK_SLS_3"
checkov -d infra --framework terraform --external-checks-dir policies/serverless --check "$CHECKS"
python3 -I .github/actions/checkov/serverless-roles.py --template cdk.out --fail
trivy rootfs --scanners vuln dist/unzipped-package
```

`tests/serverless-scan/run.sh` runs all three over the fixtures under `tests/serverless-scan/fixtures`: a Terraform and a CloudFormation pass and fail stack, templates with a shared role, and an unpacked layer holding a vendored `idna` 2.7 (`python/idna-2.7.dist-info`) with known CVEs. A layer, not a `requirements.txt`, so the repository's own dependency scanners do not read it.
