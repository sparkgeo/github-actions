# ADR 0002: cdk-nag 3 policy plugin and its validation report for the CDK DR check

**Status:** accepted · **Date:** 2026-12-09 · **Issue:** #94

## Context

Issue #94 planned the CDK DR check on cdk-nag 2: `Aspects.of(app).add(new NIST80053R5Checks())`, the per-stack CSV reports, and `NagSuppressions` for exceptions. cdk-nag 3 (the fixture pins 3.0.2; peer `aws-cdk-lib ^2.257.0`) moved to the CDK policy-validation plugin API. The app registers the pack with `addPlugins` (Python `add_plugins`), exceptions are `Validations.of(construct).acknowledge({ id, reason })`, and aws-cdk-lib writes one `cdk.out/validation-report.json` for every plugin.

## Decision

Build `dr-check-cdk.yml` and the `cdk-nag` composite on cdk-nag 3. `report.py` reads `validation-report.json`, keeps the `NIST.800.53.R5` plugin report, and filters it to the resilience subset in `policies/dr/cdk-nag-rules.txt`. The starters in `docs/examples/dr/cdk/` register the pack only when `CDK_NAG=1`, which the composite sets for its synth.

## Rationale

- cdk-nag 2 is the previous major; new consumers would start on an API its own maintainers have replaced.
- One JSON report with construct paths, stack traces and acknowledgement reasons gives file and line annotations and the reason-length check. The CSV reports have no source location.
- An acknowledgement carries a mandatory reason, so the weak-reason rule from the OpenTofu check (`docs/dr-checklist.md`) applies unchanged.

## Consequences

- The check depends on the shape of `validation-report.json` (`pluginReports[].violations[].violatingConstructs[]`, `suppressedViolations[]`). A cdk-nag or aws-cdk-lib major bump must re-run `tests/dr-check-cdk/run.sh` and the live `dr-check-cdk` CI job before it is merged.
- aws-cdk-lib writes the report on every synth and leaves out a plugin with no findings, so a report without a NIST section cannot tell a fully clean app from one that does not register cdk-nag. `report.py` warns in that case instead of failing.
- Apps still on cdk-nag 2 must migrate (`Aspects` to `addPlugins`, `NagSuppressions` to `acknowledge`) before they can use this check.
- Stack traces are recorded on the JavaScript side, so Python apps get file-level annotations.
