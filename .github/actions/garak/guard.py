#!/usr/bin/env python3
"""Refuse to scan a production endpoint (issue #105).

Usage: guard.py --config FILE [--target-name NAME] [--target-type TYPE] [--pattern REGEX]

Collects every host in the generator config (any depth) and the target name:
http(s) URLs, and dotted host names written without a scheme. Exits 1 when
a host matches the production pattern (default: a prod, prod<N>, production
or live label, or a www. host). A host the config only names through an
environment variable is not seen; a rest target with no host in its config
is refused, since its URI must be there. garak's probes
are adversarial by design; they belong against staging.
Standard library only; run with python3 -I.
"""

import argparse
import json
import re
import sys
from urllib.parse import urlparse

DEFAULT = r"(^|[.-])(prod\d*|production|live)([.-]|$)|^www\."
URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
# Scheme-less host[:port][/path], e.g. "api-prod1.example.com:8443/v1".
BARE = re.compile(r"(?<![\w@/.-])((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*)(?::\d+)?(?:/|$|\s)", re.I)


def strings(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)
    elif isinstance(node, str):
        yield node


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--target-name", default="")
    ap.add_argument("--target-type", default="")
    ap.add_argument("--pattern", default="")
    a = ap.parse_args()
    pattern = re.compile(a.pattern or DEFAULT, re.I)
    with open(a.config, encoding="utf-8") as f:
        config = json.load(f)
    hosts = set()
    for s in list(strings(config)) + [a.target_name]:
        for u in URL.findall(s):
            host = (urlparse(u).hostname or "").lower()
            if host:
                hosts.add(host)
        for h in BARE.findall(URL.sub(" ", s)):
            hosts.add(h.lower())
    bad = sorted(h for h in hosts if pattern.search(h))
    for h in bad:
        print(f"::error title=garak guard::{h} matches the production pattern; scan staging instead")
    if bad:
        sys.exit(1)
    if not hosts and (a.target_type == "rest" or a.target_type.startswith("rest.")):
        print("::error title=garak guard::no endpoint host found in the rest config; cannot check it is not production")
        sys.exit(1)
    print(f"garak guard: target hosts {', '.join(sorted(hosts)) or '(none in config)'} pass the production check")


if __name__ == "__main__":
    main()
