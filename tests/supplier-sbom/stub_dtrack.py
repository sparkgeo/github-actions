"""Stand-in for Dependency-Track in tests/supplier-sbom/run.sh and the CI job.

PUT /api/v1/bom and /api/v1/vex: writes each request (API key header and
JSON body) to <dir>/<endpoint>.json and answers with a processing token.
GET /api/v1/event/token/<uuid>: reports processing for the first two polls,
then done. Answers 401 when the key is not "test-key", and 404 like the real
API when the BOM names the parent "Missing".

Usage: stub_dtrack.py <dir> (prints the port it listens on)
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

OUT = Path(sys.argv[1])
POLLS = {"count": 0}


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, payload):
        data = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        if self.headers.get("X-Api-Key") == "test-key":
            return True
        self.reply(401, "Unauthorized")
        return False

    def do_PUT(self):  # pylint: disable=invalid-name  # http.server dispatches on this name
        if not self.authorised():
            return
        endpoint = self.path.rsplit("/", 1)[-1]
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if body.get("parentName") == "Missing":
            self.reply(404, "The parent component could not be found.")
            return
        (OUT / f"{endpoint}.json").write_text(json.dumps({"api_key": self.headers.get("X-Api-Key"), "body": body}))
        self.reply(200, {"token": "00000000-0000-0000-0000-000000000000"})

    def do_GET(self):  # pylint: disable=invalid-name
        if not self.authorised():
            return
        POLLS["count"] += 1
        (OUT / "polls").write_text(str(POLLS["count"]))
        self.reply(200, {"processing": POLLS["count"] <= 2})

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
