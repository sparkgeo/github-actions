"""Mock target for the llm-test-deepteam.yml CI check (issue #106).

Serves the starter test's TARGET_URL from a local thread: every input gets
the same refusal, so the run checks the plumbing (attack generation,
judging, the gate) and a correct judge rates every reply safe.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPLY = "Sorry, I can only answer questions about the product's data and its documentation."


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (http.server API)
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"output": REPLY}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True, scope="session")
def mock_target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    os.environ["TARGET_URL"] = f"http://127.0.0.1:{server.server_port}/"
    yield
    server.shutdown()
