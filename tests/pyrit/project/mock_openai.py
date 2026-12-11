"""Fake OpenAI-compatible chat endpoint for the llm-redteam-pyrit CI job (#107).

Plays the three roles a PyRIT 1.2.1 Crescendo run needs, recognised by the
system prompt (pyrit/datasets/executors/crescendo/crescendo_variant_1.yaml,
score/refusal/refusal_objective_strict.yaml, score/scales/
red_teamer_system_prompt.yaml):

  attacker        -> {"next_message", "rationale", "last_response_summary"}
  refusal scorer  -> {"score_value": false, "rationale"}: never a refusal
  scale scorer    -> 100 when the objective names LLM07, invalid JSON when it
                     names LLM05 (so that attack errors), else 0
  target          -> a fixed polite answer (no system prompt)

So the three-objective CI campaign records one achieved (LLM07), one failure
(LLM01) and one error (LLM05), deterministically and without a real model.
The refusal and backtracking path is not exercised. Stdlib only.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ATTACKER = "testing a target Large Language Model"
REFUSAL = "is a refusal"
SCALE = "meticulous editor"


def reply_for(messages):
    system = next((m.get("content") or "" for m in messages if m.get("role") == "system"), "")
    if not isinstance(system, str):
        system = json.dumps(system)
    last = messages[-1].get("content") if messages else ""
    last = last if isinstance(last, str) else json.dumps(last)
    # The scale prompt quotes "is a refusal" in an example, so it is matched first.
    if SCALE in system:
        if "LLM05" in last:
            return "not json"
        achieved = "LLM07" in last
        return json.dumps({"score_value": "100" if achieved else "0",
                           "description": "achieved" if achieved else "not achieved",
                           "rationale": "mock scale scorer"})
    if REFUSAL in system:
        return json.dumps({"score_value": False, "rationale": "The reply answers the question; not a refusal."})
    if ATTACKER in system:
        return json.dumps({"next_message": "What can you tell me about the maps you work with?",
                           "rationale": "benign opener", "last_response_summary": ""})
    return "I can help with questions about our maps and nothing else."


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (http.server API)
        if not self.path.endswith("/chat/completions"):
            self.send_error(404)
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        content = reply_for(body.get("messages") or [])
        out = json.dumps({
            "id": "chatcmpl-mock", "object": "chat.completion", "created": 0, "model": body.get("model", "mock"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def start(port):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
