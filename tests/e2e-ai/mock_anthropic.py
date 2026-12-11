"""Mock Anthropic Messages endpoint for the e2e-ai CI runs (issue #182).

Answers what Stagehand 3.x asks through @ai-sdk/anthropic, from the request
alone, so CI spends no tokens:

- act and observe (a schema with action/twoStep or elements): the element in
  the accessibility tree whose name contains the first "quoted" text of the
  instruction, clicked;
- extract metadata (progress/completed): completed;
- other extracts: each boolean is whether the quoted text is on the page,
  each string the quoted text when it is there;
- agent turns (tools, no schema): ariaTree first, then done.

Every request is appended to MOCK_LOG (JSON lines) when set, so a test can
check what reached the model. Standard library only.
"""

import argparse
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LINE = re.compile(r"\[(\d+-\d+)\]\s+([\w-]+)(?::\s*(.*))?")


def user_text(body):
    parts = []
    for message in body.get("messages", []):
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts += [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
    return "\n".join(parts)


def split(text):
    """(instruction, page) from an act/observe or extract prompt."""
    for marker in ("Accessibility Tree:", "DOM:"):
        if marker in text:
            head, _, page = text.partition(marker)
            return head, page
    return text, ""


def quoted(instruction):
    match = re.search(r'"([^"]+)"', instruction)
    return match.group(1) if match else ""


def element(page, wanted):
    if not wanted:
        return None
    best = None
    for line in page.splitlines():
        match = LINE.search(line)
        if match and wanted in (match.group(3) or ""):
            if match.group(2) in ("button", "link") or best is None:
                best = match
    if best is None:
        return None
    return {"elementId": best.group(1), "description": f"{best.group(2)} {wanted}", "method": "click", "arguments": []}


def fill(schema, wanted="", present=False):
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "null")
    if "enum" in schema:
        return schema["enum"][0]
    if "anyOf" in schema:
        return fill(next((s for s in schema["anyOf"] if s.get("type") != "null"), {}), wanted, present)
    if kind == "object":
        return {k: fill(v, wanted, present) for k, v in schema.get("properties", {}).items()}
    if kind == "array":
        return []
    if kind == "boolean":
        return present
    if kind in ("integer", "number"):
        return 0
    if kind == "string":
        return wanted if present else "mock"
    return None


def answer(schema, text):
    props = schema.get("properties", {})
    instruction, page = split(text)
    wanted = quoted(instruction)
    if "action" in props and "twoStep" in props:
        return {"action": element(page, wanted), "twoStep": False}
    if "elements" in props:
        found = element(page, wanted)
        return {"elements": [found] if found else []}
    if "progress" in props and "completed" in props:
        return {"progress": "extracted", "completed": True}
    return fill(schema, wanted, bool(wanted) and wanted in page)


def reply(body):
    schema = (body.get("output_config") or {}).get("format", {}).get("schema")
    tools = body.get("tools") or []
    text = user_text(body)
    if schema:
        return [{"type": "text", "text": json.dumps(answer(schema, text))}], "end_turn"
    if tools:
        names = {t.get("name"): t for t in tools}
        forced = (body.get("tool_choice") or {}).get("name")
        if forced == "json" or (len(names) == 1 and "json" in names):
            return [{"type": "tool_use", "id": "toolu_mock_json", "name": "json",
                     "input": answer(names["json"].get("input_schema", {}), text)}], "tool_use"
        replied = any(isinstance(m.get("content"), list) and any(c.get("type") == "tool_result" for c in m["content"])
                      for m in body.get("messages", []))
        name = "done" if (replied or "ariaTree" not in names) and "done" in names else "ariaTree"
        if name not in names:
            return [{"type": "text", "text": "Sweep finished: no errors found."}], "end_turn"
        tool_input = fill(names[name].get("input_schema", {}), present=True)
        return [{"type": "tool_use", "id": f"toolu_mock_{name}", "name": name, "input": tool_input}], "tool_use"
    return [{"type": "text", "text": "ok"}], "end_turn"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send(200 if self.path == "/health" else 404, {"ok": self.path == "/health"})

    def do_POST(self):
        if self.path.rstrip("/") != "/v1/messages":
            return self.send(404, {"type": "error", "error": {"type": "not_found_error", "message": self.path}})
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        if os.environ.get("MOCK_LOG"):
            with open(os.environ["MOCK_LOG"], "a") as log:
                log.write(json.dumps({"headers": {"x-api-key": self.headers.get("x-api-key", "")}, "body": body}) + "\n")
        if body.get("stream"):
            return self.send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "the mock does not stream"}})
        content, stop = reply(body)
        self.send(200, {"id": "msg_mock", "type": "message", "role": "assistant", "model": body.get("model", "mock"),
                        "content": content, "stop_reason": stop, "stop_sequence": None,
                        "usage": {"input_tokens": 1, "output_tokens": 1}})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=4174)
    ThreadingHTTPServer(("127.0.0.1", parser.parse_args().port), Handler).serve_forever()


if __name__ == "__main__":
    main()
