"""CI campaign for llm-redteam-pyrit.yml (#107): the starter campaign in
docs/examples/pyrit against mock_openai.py, which plays the target, the
attacker and both scorers. No tokens are spent; LLM_API_KEY only gates the run.
"""

import asyncio
import os
import sys

import mock_openai

PORT = 18080  # target.json points here
os.environ["PYRIT_ATTACKER_BASE_URL"] = f"http://127.0.0.1:{PORT}/v1"
os.environ["PYRIT_ATTACKER_MODEL"] = "mock"
# A broken mock reply should fail fast, not wait out PyRIT's 10 retries.
os.environ.setdefault("RETRY_MAX_NUM_ATTEMPTS", "2")
os.environ.setdefault("RETRY_WAIT_MIN_SECONDS", "0")
os.environ.setdefault("RETRY_WAIT_MAX_SECONDS", "1")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "docs", "examples", "pyrit"))

import crescendo_campaign  # noqa: E402

if __name__ == "__main__":
    mock_openai.start(PORT)
    asyncio.run(crescendo_campaign.main())
