"""Stub for the virtual-patch tests (issue #276): python3 stub.py PORT MODE [BIND].

A request whose raw path or query names etc/passwd is the exploit:
vulnerable: it gets the file (200).
patched:    it gets 404.
waf:        it gets 403 and a block page.
leaky:      it gets 403 and the file (a WAF that marks but does not stop it).
error:      every request gets 503 (an origin that is down).
blockall:   every request gets 403 and the block page (an edge that blocks the runner).
Anything else gets 200 "ok". A request with gz=1 that accepts gzip gets a gzip body.
HEAD gets the headers only. BIND defaults to 127.0.0.1.
"""
import gzip
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, MODE = int(sys.argv[1]), sys.argv[2]
BIND = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
BLOCK = b"Request blocked by the stub WAF --blocked--\n"


class Handler(BaseHTTPRequestHandler):
    def _answer(self):
        exploit = "etc/passwd" in self.path
        if MODE == "error":
            status, body = 503, b"unavailable\n"
        elif MODE == "blockall" or (exploit and MODE == "waf"):
            status, body = 403, BLOCK
        elif not exploit:
            status, body = 200, b"ok\n"
        elif MODE == "vulnerable":
            status, body = 200, PASSWD
        elif MODE == "leaky":
            status, body = 403, PASSWD
        else:
            status, body = 404, b"not found\n"
        gz = "gz=1" in self.path and "gzip" in self.headers.get("Accept-Encoding", "")
        if gz:
            body = gzip.compress(body)
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        if gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _answer

    def log_message(self, *args):
        pass


ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
