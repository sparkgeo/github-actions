# Sigma detection rules: lint, test case, conversion

SecOps plan Step 9 Standard and Step 40 (issue #177): detection rules are kept as Sigma in git, validated in CI, converted to the SIEM on merge, and each carries a test case that must fire under emulation. A rule that only exists in the SIEM console has no review, no history and no proof it fires. `sigma-lint.yml` is the gate; `sigma-cli` with a pySigma backend does the checking and the conversion.

## Layout in a consuming repository

```text
detections/
  rules/<name>.yml        Sigma rules (*.yml or *.yaml), one per file; filters and correlations too
  tests/<rule id>.yml     one test case per rule, keyed by the rule's id
```

A rule's `id` must be a UUID that no other rule uses: the test case and the converted query are both keyed by it, so a copied rule that keeps the original id is an error.

## Test case

File: `<tests-dir>/<rule id>.yml` (or `.yaml`), with `technique`, `source` and `expect` (and `steps` for a manual source). The schema is in [`docs/validation.md`](validation.md) section 7 (#176). Without a valid test case the rule is unproven and the lint fails (`require-test-case`, default on).

Checks: `technique` matches `T####` or `T####.###`; `source` is `atomic:<36-character guid>`, `stratus:<technique id>` or `manual`; a `manual` source has non-empty `steps`; `expect` is `detected` or `prevented`. A test case whose id matches no rule is a warning (orphan). Sigma filters need no test case. The `stratus:` sources are what `stratus-red-team.yml` (#178) runs.

## What runs

| Step | Command | Result |
|---|---|---|
| Install | `python3 -m venv` + `pip install --require-hashes --no-deps -r requirements.txt` | sigma-cli 3.1.0, pySigma and the supported backends, hash-locked ([`requirements.txt`](../.github/actions/sigma-lint/requirements.txt), Python 3.12). PyPI is the only egress |
| Check | `sigma check -P '*.y*ml' --junitxml` over `rules-dir` | rule errors (parse, identifier, condition) are PR annotations and fail the job; validator issues (naming, best practice) are warnings. The `attacktag` and `d3_fendtag` validators are skipped (`exclude-validators`): they download MITRE ATT&CK and D3FEND data from GitHub at run time, and the test-case check validates technique ids offline |
| Rules | [`check.py`](../.github/actions/sigma-lint/check.py) | every rule parses as a mapping and has a unique UUID `id` |
| Test cases | `check.py` | schema above; missing or malformed fails with `require-test-case` |
| Convert | `sigma convert -t <backend> [-p <pipeline>] --fail-unsupported --filter <each filter>` per rule into `<output-dir>/<rule id>.txt` | a failed conversion, or one that produces no query, is an error. Every Sigma filter in the rules directory is applied; a correlation rule is converted together with the rules it names. A rule with a rule error is not converted until it is fixed |
| Summary | job summary | rule and filter counts, rules per `logsource` product, rules without a test case, conversion failures, rules whose `modified` (or `date`) is older than `stale-days` (365) for review |

`backend` is a sigma-cli target from the locked backends (`sigma list targets`): `splunk`, `splunk_spl2`, `lucene`, `esql`, `eql`, `elastalert` (Elastic), `opensearch_lucene`, `open_search_ppl` (OpenSearch), `kusto` (Microsoft Sentinel), `secops` (Google SecOps, formerly Chronicle), `loki`. `none` skips conversion. Another SIEM means adding its pySigma plugin to `requirements.txt` in this repository, so every install stays hash-checked. Backends that need a processing pipeline (Splunk does) convert `--without-pipeline` when `pipeline` is empty; set `pipeline` to an identifier from `sigma list pipelines <backend>` or a YAML file in the repository for field mapping.

## Hand-off to the SIEM

On a push to the default branch, and only then, the converted queries are uploaded as the artefact `artifact-name` (default `sigma-<backend>`): one file per rule, `<rule id>.txt`. Pull requests, `schedule` and `workflow_dispatch` runs convert as a dry run and upload nothing. The consuming repository's push job (per SIEM, outside this repository) downloads the artefact and creates or updates the saved searches. The rule `id` is the stable key: renaming a rule file does not change it.

## Consuming

```yaml
jobs:
  sigma-lint:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/sigma-lint.yml@<SHA>
    with:
      actions-ref: <SHA>       # same SHA as above
      backend: splunk
      # pipeline: <identifier from sigma list pipelines splunk, or a YAML file>
      # rules-dir: detections/rules
      # tests-dir: detections/tests
```

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `rules-dir` | `detections/rules` | Sigma rules, filters and correlations |
| `tests-dir` | `detections/tests` | one test case per rule id |
| `backend` | `none` | sigma-cli target (list above); `none` skips conversion |
| `pipeline` | empty | processing pipeline identifier or YAML file |
| `require-test-case` | `true` | a missing or malformed test case is an error, not a warning |
| `stale-days` | `365` | rules not modified for this many days are listed for review |
| `exclude-validators` | `attacktag,d3_fendtag` | `sigma check` validators to skip |
| `artifact-name` | empty (`sigma-<backend>`) | artefact name; set a distinct one when calling the workflow more than once in a run |
| `actions-ref` | required | ref of this repository to load the composite from; pin it to the same SHA as the workflow (#282) |
| `runs-on` | `blacksmith-2vcpu-ubuntu-2404` | runner label; `ubuntu-latest` without Blacksmith |
| `timeout-minutes` | `15` | job timeout |

### Outputs

`rule-count` (rules parsed, filters not counted), `converted-count`, `missing-test-count`, `error-count`.

## Tested

[`tests/sigma-lint/run.sh`](../tests/sigma-lint/run.sh) builds the locked virtualenv and runs `sigma check` and `check.py` on fixture sets:
- one passing rule and test case, one rule whose id is not a UUID, and one rule with no test case that is due for review;
- an orphan test case, malformed test cases of each kind (errors with `require-test-case`, warnings without), and valid `atomic`, `manual` and `.yaml` test cases;
- rule parse errors (invalid YAML, a list, no id, not UTF-8) and a duplicate id in a `.yaml` rule;
- a timestamp `modified` and a list `logsource`, and `rules-dir` given as `./rules` and as an absolute path;
- a newline in a test-case value, which must not start a workflow command;
- splunk conversion with two rules of the same file name in different directories, an unsupported rule, a filter and a correlation;
- a missing rules directory, and an empty one.

The CI job runs it, then the composite on the clean fixture (must pass) and on the broken fixture with and without `require-test-case` (must fail with the expected counts). `sigma-lint-workflow` calls the reusable workflow at the PR head and checks its outputs; on main it uploads `sigma-splunk`.
