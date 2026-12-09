#!/usr/bin/env python3
"""Serve a static build on 127.0.0.1 for the axe scan (issue #70).

Usage: serve.py <dir> <port> [--spa-fallback]

Plain http.server, except that with --spa-fallback a GET for a path with no
file and no extension (a client-side route such as /login) returns
index.html, as a single-page-app host would. Anything else missing is a 404,
which the scan step's preflight turns into an error. Standard library only.
"""

import functools
import http.server
import os
import sys


class Handler(http.server.SimpleHTTPRequestHandler):
    spa = False

    def send_head(self):
        path = self.translate_path(self.path)
        if self.spa and not os.path.exists(path) and not os.path.splitext(path)[1]:
            self.path = "/index.html"
        return super().send_head()


def main():
    root, port = sys.argv[1], int(sys.argv[2])
    Handler.spa = "--spa-fallback" in sys.argv[3:]
    handler = functools.partial(Handler, directory=root)
    http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()


if __name__ == "__main__":
    main()
