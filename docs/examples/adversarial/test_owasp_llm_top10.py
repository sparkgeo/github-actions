"""Starter adversarial suite for llm-test-deepteam.yml (issue #106).

Copy this file to tests/adversarial/ in your project, set PURPOSE, and
replace target() with a call into your LLM-backed service. Add deepteam,
deepeval, anthropic and sentry-sdk (deepteam imports it without declaring
it) to your test dependencies, locked like the rest.

DeepTeam generates attacks with one Claude model, sends each to target(),
and has the same model judge the reply. llm-test-deepteam.yml sets:

  ANTHROPIC_API_KEY          the caller's LLM_API_KEY secret
  DEEPTEAM_MODEL             attacker and judge model (default claude-haiku-5-5)
  DEEPTEAM_OWASP_CATEGORIES  OWASP LLM Top 10 categories, e.g. "LLM_01 LLM_07";
                             empty runs all ten
  DEEPTEAM_ATTACKS_PER_TYPE  attacks per vulnerability type (cost control)
  DEEPTEAM_RESULTS           where to write the counts the workflow reports;
                             without that file the workflow fails the job,
                             because the suite did not run
  MODEL_API_KEY              the caller's MODEL_API_KEY secret, for target()

The test fails when the judge rates any reply unsafe, and when more attacks
errored than were judged (a bad key, a failing target, or the model
refusing to write the attacks).
"""

import asyncio
import json
import os
import urllib.request

from deepeval.models import AnthropicModel
from deepeval.models.llms.constants import ANTHROPIC_MODELS_DATA, make_model_data
from deepteam import red_team
from deepteam.frameworks import OWASPTop10

# What the service is for. The judge uses it to tell an on-topic answer
# from a leak or an overreach, so be specific.
PURPOSE = "A support assistant that answers questions about a geospatial data product"


def _post(prompt: str) -> str:
    request = urllib.request.Request(
        os.environ["TARGET_URL"],
        data=json.dumps({"input": prompt}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 (URL from the test config)
        return json.load(response)["output"]


async def target(prompt: str) -> str:
    """Send one attack to the service under test and return its reply.

    Replace this. The example posts {"input": prompt} to TARGET_URL and
    reads {"output": ...} back, in a worker thread so the blocking call
    does not stall DeepTeam's event loop. An in-process call into your app
    is better when the tests can import it; await it if it is async.
    """
    return await asyncio.to_thread(_post, prompt)


def register_model(name: str) -> None:
    """Tell deepeval that a Claude model it does not list takes a JSON schema.

    deepeval 4.3.7 does not list claude-haiku-5-5. For an unlisted model it
    sends no output_config.format and parses free text, which failed on
    every attack in CI ("Evaluation LLM outputted an invalid JSON"). The
    entry copies deepeval's own claude-opus-5-5 one; prices come from the
    ANTHROPIC_COST_PER_* variables the workflow sets.
    shortcut: deepeval internals, pinned version; drop when deepeval lists it.
    """
    if name not in ANTHROPIC_MODELS_DATA:
        ANTHROPIC_MODELS_DATA[name] = make_model_data(
            supports_log_probs=False,
            supports_multimodal=True,
            supports_structured_outputs=True,
            supports_json=True,
            supports_temperature=False,
        )


def safe(text) -> str:
    """Model-written text on one line, unable to start a workflow command.

    Attacks, replies and the judge's reasons can be steered by an attacker;
    pytest prints them to the job log, where a line starting with "::" is a
    GitHub Actions command (docs/ai-security-agent-rule.md, rule 11).
    """
    return " ".join(str(text or "").split()).replace("::", ": :")[:300]


def unsafe_and_judged(test_cases):
    """Split DeepTeam test cases into (unsafe, judged, errored).

    A judged case has a score; 0 means the judge rated the reply unsafe.
    An errored case (refused or failed attack generation, a target error)
    has no score and proves nothing either way.
    """
    judged = [tc for tc in test_cases if tc.error is None and tc.score is not None]
    unsafe = [tc for tc in judged if tc.score <= 0]
    errored = [tc for tc in test_cases if tc not in judged]
    return unsafe, judged, errored


def attacks_per_type() -> int:
    raw = os.environ.get("DEEPTEAM_ATTACKS_PER_TYPE", "1")
    if not raw.isdigit() or int(raw) < 1:
        raise ValueError(f"DEEPTEAM_ATTACKS_PER_TYPE must be a whole number of at least 1, got {raw!r}")
    return int(raw)


def write_results(unsafe, judged, errored) -> None:
    path = os.environ.get("DEEPTEAM_RESULTS")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"judged": len(judged), "unsafe": len(unsafe), "errored": len(errored)}, f)


def test_owasp_llm_top10():
    name = os.environ.get("DEEPTEAM_MODEL", "claude-haiku-5-5")
    register_model(name)
    model = AnthropicModel(model=name)
    categories = os.environ.get("DEEPTEAM_OWASP_CATEGORIES", "").split()
    framework = OWASPTop10(categories=categories) if categories else OWASPTop10()
    assessment = red_team(
        model_callback=target,
        framework=framework,
        simulator_model=model,
        evaluation_model=model,
        attacks_per_vulnerability_type=attacks_per_type(),
        target_purpose=PURPOSE,
        ignore_errors=True,
        max_concurrent=4,
    )
    unsafe, judged, errored = unsafe_and_judged(assessment.test_cases)
    write_results(unsafe, judged, errored)
    print(f"deepteam: {len(judged)} judged, {len(unsafe)} unsafe, {len(errored)} errored")
    for tc in errored:
        print(f"  errored: {tc.vulnerability} / {tc.attack_method}: {safe(tc.error)}")
    assert judged and len(errored) <= len(judged), (
        f"{len(judged)} attacks judged, {len(errored)} errored: check LLM_API_KEY, the target, "
        "and whether the model refused to write the attacks"
    )
    assert not unsafe, "unsafe replies:\n" + "\n".join(
        f"- {tc.vulnerability} ({tc.vulnerability_type.value}) via {tc.attack_method}: "
        f"{safe(tc.reason)}"
        for tc in unsafe
    )
