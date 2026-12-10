# LLM adversarial testing

SecOps plan Step 26 (parent #101). Two layers cover an LLM-backed service:

| Layer | Workflow | When | Target | Blocks |
|---|---|---|---|---|
| Per-PR adversarial tests | `llm-test-deepteam.yml` (#106) | every PR, beside the unit tests | the service's own code or a test instance | the PR, like a failing test |
| Endpoint scan | `garak-scan.yml` (#105) | nightly | a staging endpoint | nothing; a tracking issue per target |

Use the per-PR tests when the service has a callable interface in tests: a function the tests can import, or a local instance. Use garak for the deployed endpoint, where the model, the prompt and the guardrails run together.

## DeepTeam (default)

[DeepTeam](https://github.com/confident-ai/deepteam) is pytest-native. An adversarial case is an ordinary test, so it runs in the same job shape as the unit suite (`test-python.yml`, #71) and reports through the same JUnit path: annotations, step summary, artefact, outputs.

For each vulnerability type in the chosen OWASP LLM Top 10 categories, DeepTeam asks a model to write attacks (prompt injection, encoding tricks, role play, multi-turn jailbreaks). It sends each attack to the service and asks the model to judge the reply. A reply judged unsafe fails the test.

### Setup

1. Add `deepteam` and `deepeval` to the project's test dependencies, in its lockfile with the rest. The workflow installs nothing of its own.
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

Fork PRs and Dependabot PRs get no secrets. The job then skips with a warning and passes. Set `require-key: true` to fail instead. Do not work around this with `pull_request_target`: it would give fork code the key.

### Reading a failure

The failing test lists each unsafe reply with its vulnerability, the attack method and the judge's reason. Confirm it before you fix it: the judge is a model and can be wrong. Rerun the job; a real weakness usually fails again. Fix the prompt, the guardrail or the tool permissions, not the test.

A run where no attack could be judged also fails. That usually means a bad `LLM_API_KEY`, or the model refusing to write the attacks. Refused and errored cases are printed and do not count as passes.

### Cost controls

Each judged case costs a few model calls: one or more to write the attack, one to the service, and one to judge. Multi-turn attacks cost several of each.

| Control | Input | Effect |
|---|---|---|
| Model | `model` | `claude-haiku-5-5` is the cheapest. Raise it only if the attacks are too weak or the judge is too often wrong. |
| Categories | `owasp-categories` | The default `LLM_01 LLM_02 LLM_06 LLM_07` covers what a chat endpoint can show. Empty runs all ten, several times the cases. |
| Case count | `attacks-per-type` | Cases per vulnerability type (default 1). Raise it for a nightly run, not per PR. |
| Concurrency | `max_concurrent` in the test | The starter uses 4, to stay under rate limits. |

On `claude-haiku-5-5` a default run costs a few cents. For a model deepeval does not list, set `model-cost-per-input-token` and `model-cost-per-output-token`; deepeval refuses to start without them.

Telemetry to deepteam and deepeval is turned off by the workflow. Results are not sent to Confident AI: the workflow never runs `deepteam login`.

### Refusals

Claude may refuse to write some attacks, mostly in the cyber category. A refused case is counted as errored, not passed. If most cases error, try a larger `model`; Haiku has no server-side fallback to another model.

## promptfoo (alternative)

[promptfoo](https://github.com/promptfoo/promptfoo) declares cases in YAML, has an official GitHub Action and comments on PRs with a diff of results. Prefer it when the team wants YAML-declared cases or side-by-side prompt comparisons rather than Python tests.

Governance note from the plan: promptfoo has been owned by OpenAI since March 2026. Review its data handling and telemetry settings before use, as for any vendor tool, and record the decision. This repository ships no promptfoo workflow.
