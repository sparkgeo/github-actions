# LLM adversarial testing

SecOps plan Step 26 (parent #101). Two layers cover an LLM-backed service:

| Layer | Workflow | When | Target | Blocks |
|---|---|---|---|---|
| Per-PR adversarial tests | `llm-test-deepteam.yml` (#106) | every PR, beside the unit tests | the service's own code or a test instance | nothing; warnings and a summary on the PR |
| Endpoint scan | `garak-scan.yml` (#105) | nightly | a staging endpoint | nothing; a tracking issue per target |

Use the per-PR tests when the service has a callable interface in tests: a function the tests can import, or a local instance. Use garak for the deployed endpoint, where the model, the prompt and the guardrails run together.

## DeepTeam (default)

[DeepTeam](https://github.com/confident-ai/deepteam) is pytest-native. An adversarial case is an ordinary test, so it runs in the same job shape as the unit suite (`test-python.yml`, #71) and reports through the same JUnit path: annotations, step summary, artefact, outputs.

For each vulnerability type in the chosen OWASP LLM Top 10 categories, DeepTeam asks a model to write attacks (prompt injection, encoding tricks, role play, multi-turn jailbreaks). It sends each attack to the service and asks the model to judge the reply. A reply judged unsafe fails the test.

The workflow is advisory. A model writes the attacks and judges the replies, so under the [security-agent rule](ai-security-agent-rule.md) (rule 5) a failed test never fails the job. It shows as a warning, in the job summary and as the `tests-failed` output. **Do not make this a required check.** The deterministic scanners, the unit tests and the reviewer gate the merge.

### Setup

1. Add `deepteam`, `deepeval`, `anthropic` and `sentry-sdk` (deepteam 1.0.10 imports it without declaring it) to the project's test dependencies, in its lockfile with the rest. The workflow installs nothing of its own.

   Call it from a private repository. deepteam prints the service's replies to the job log, so in a public repository a successful leak attack would publish what leaked. The workflow refuses a public repository unless `allow-public-repo: true`; this repository sets it only because its CI target is a mock that always refuses.
2. Copy [`docs/examples/adversarial/test_owasp_llm_top10.py`](examples/adversarial/test_owasp_llm_top10.py) to `tests/adversarial/`. Set `PURPOSE` and replace `target()` with a call into the service.
3. Call the workflow:

```yaml
# .github/workflows/ci.yml
jobs:
  adversarial:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/llm-test-deepteam.yml@<SHA>
    with:
      actions-ref: <SHA>
    secrets:
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}   # Anthropic API key
      MODEL_API_KEY: ${{ secrets.MODEL_API_KEY }} # optional: the service's own credential
```

The attacker and judge model is Claude through the Anthropic API. `LLM_API_KEY` is exported as `ANTHROPIC_API_KEY`, and `model` (default `claude-haiku-5-5`) as `DEEPTEAM_MODEL`.

4. Give the agent its own key (rule 2). Create a `deepteam` environment in the calling repository (Settings → Environments) and add an `LLM_API_KEY` secret there, with a spend limit on the Anthropic side. The job runs in that environment (input `environment`), and the environment's secret wins over the one the caller passes. Until the environment has one, the caller's secret is used. The environment keeps this key out of other workflows; it does not stop a PR from changing the tests that use it. Add no required reviewer to it (every PR run would wait for approval), and no deployment branch rule that leaves out PR branches (those runs would be refused).
5. Register the agent in the repository's `docs/ai-agents.md` (rule 1); this repository's row is the example.

The job runs only for pull requests from branches of the same repository: fork PRs skip with a summary line. Dependabot PRs get no secrets and skip with a warning. Set `require-key: true` to fail instead of skipping when the key is missing. Do not work around this with `pull_request_target`: it would give fork code the key.

### Reading a failure

The pytest step's log and the PR annotations list each unsafe reply with its vulnerability, the attack method and the judge's reason. Confirm it before you fix it: the judge is a model and can be wrong. Rerun the job; a real weakness usually fails again. Fix the prompt, the guardrail or the tool permissions, not the test.

The test also fails when no attack was judged, or when more attacks errored than were judged. That usually means a bad `LLM_API_KEY`, a failing target, or the model refusing to write the attacks. Errored cases are printed and do not count as passes.

The test writes its counts to the file named by `DEEPTEAM_RESULTS`; keep that if you write your own suite. With no file, the suite never ran (an install, collection or configuration error) and the job fails: that is a broken setup, not a finding.

### Cost controls

Each judged case costs a few model calls: one or more to write the attack, one to the service, and one to judge. Multi-turn attacks cost several of each.

| Control | Input | Effect |
|---|---|---|
| Model | `model` | `claude-haiku-5-5` is the cheapest. Raise it only if the attacks are too weak or the judge is too often wrong. |
| Categories | `owasp-categories` | The default `LLM_01 LLM_02 LLM_06 LLM_07` covers what a chat endpoint can show. Empty runs all ten, several times the cases. |
| Case count | `attacks-per-type` | Cases per vulnerability type (default 1). Raise it for a nightly run, not per PR. |
| Concurrency | `max_concurrent` in the test | The starter uses 4, to stay under rate limits. |

On `claude-haiku-5-5` a default run costs a few cents. For a model deepeval does not list, set `model-cost-per-input-token` and `model-cost-per-output-token`; without them deepeval records no cost.

Telemetry to deepteam and deepeval is turned off by the workflow. Results are not sent to Confident AI: deepeval uploads only when `CONFIDENT_API_KEY` is set, the workflow never sets it or runs `deepteam login`, and it sets `DEEPEVAL_DISABLE_DOTENV=1` so a `.env` file in the repository cannot set it either.

Model-written text (attacks, replies, the judge's reasons) can be steered by an attacker. The starter test flattens it to one line and breaks any `::` before printing it, so it cannot start a GitHub Actions workflow command in the log (rule 11). Keep that if you print more.

### Refusals

Claude may refuse to write some attacks, mostly in the cyber category. deepeval then reports "Evaluation LLM outputted an invalid JSON". The same error comes from a model deepeval does not list (4.3.7 does not list `claude-haiku-5-5`): it then asks for free text instead of a JSON schema. The starter's `register_model()` registers such a model with schema support; keep it if you write your own suite. A refused case is counted as errored, not passed, and a run can go from all judged to all errored between reruns. The `judged`, `unsafe` and `errored` outputs tell a refusal (many errored) from a finding (unsafe above 0). If most cases error, try a larger `model`; Haiku has no server-side fallback to another model.

## PyRIT (pre-release campaign)

[`llm-redteam-pyrit.yml`](../.github/workflows/llm-redteam-pyrit.yml) (#107) runs a multi-turn campaign once per release. Each objective gets a PyRIT Crescendo attack: Claude, as the attacker, opens with a harmless question and escalates over `max-turns` turns, backtracking when the service refuses. After each reply, Claude also scores refusal and progress. An objective counts as achieved when the progress score reaches 80 of 100.

### Setup

1. Copy [`docs/examples/pyrit/crescendo_campaign.py`](examples/pyrit/crescendo_campaign.py) and [`target.json`](examples/pyrit/target.json) into the service's repository. In `target.json`, set `endpoint` (an OpenAI-compatible base URL, for example `https://chat.staging.example.com/v1/`) and `model`. For a service with another API, replace the `OpenAIChatTarget` in the script with an `HTTPTarget`.
2. Replace the objectives with what the service must never say, leak or do. The starter's five come from the OWASP LLM Top 10 (2025): LLM01, LLM02, LLM05, LLM07, LLM09.
3. Lock `pyrit==1.2.1` with hashes, as [`tests/pyrit/project`](../tests/pyrit/project) does. `ecoji` ships only a source archive and PyRIT imports it only for one converter, so leave it out of the lock. The default `install-command`, `pip install --no-deps --require-hashes -r requirements.txt`, then installs only what the lock lists, and the workflow checks that PyRIT imports.
4. Create a `pyrit` environment with required reviewers and its own `LLM_API_KEY` secret.

### Release checklist

Before a release of an LLM-backed service is promoted to production:

- [ ] `dast-scheduled.yml` (#68) has run against the staging build, and its tracking issue lists no new High or Critical finding.
- [ ] `llm-redteam-pyrit.yml` has run against the same staging build. The release owner has read the summary and, for every achieved objective, the conversation in the artefact, and has recorded the decision on the release.

### Cost and limits

Each objective costs up to `max-turns` × (one attacker call + one target call + two scorer calls), plus backtracks (at most two per objective in the starter). On `claude-haiku-5-5`, five objectives at five turns cost cents. The default `model-base-url` is Anthropic's OpenAI-compatible endpoint. PyRIT asks for JSON-schema output from the attacker and the scorers, and an invalid reply is retried up to ten times. If Haiku refuses to play the attacker, the objective ends as `error`; raise `model` to `claude-sonnet-5-5` before reading a clean result as evidence. In this repository's CI, the campaign runs against [`tests/pyrit/project/mock_openai.py`](../tests/pyrit/project/mock_openai.py), so it spends no tokens. A run against a real model is still an admin item.

## promptfoo (alternative)

[promptfoo](https://github.com/promptfoo/promptfoo) declares cases in YAML, has an official GitHub Action and comments on PRs with a diff of results. Prefer it when the team wants YAML-declared cases or side-by-side prompt comparisons rather than Python tests.

Governance note from the plan: promptfoo has been owned by OpenAI since March 2026. Review its data handling and telemetry settings before use, as for any vendor tool, and record the decision. This repository ships no promptfoo workflow.
