"""Refuse a target that is not plainly staging before any active scan runs (issue #68).

Usage: guard.py --target URL --allow REGEX --pattern REGEX [--origin-only]
Both patterns are matched (re.search, case-insensitive) against the target's
host name. The host must match --allow (the staging allowlist) and must not
match --pattern (production). --origin-only also refuses a path: the ZAP full
scan resets the target to scheme://host/ and attacks the whole origin.
Any refusal, a URL without http(s) or a host, or an invalid pattern exits 1
with an ::error annotation.
"""

import argparse
import re
import sys
from urllib.parse import urlparse


def compile_or_exit(name, pattern):
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as err:
        sys.exit(f"::error title=dast-scheduled::{name} is not a valid regular expression: {err}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--allow", required=True)
    ap.add_argument("--pattern", required=True)
    ap.add_argument("--origin-only", action="store_true")
    args = ap.parse_args()
    url = urlparse(args.target)
    if url.scheme not in {"http", "https"} or not url.hostname:
        sys.exit(f"::error title=dast-scheduled::target-url '{args.target}' must be an http(s) URL with a host")
    allow = compile_or_exit("staging-pattern", args.allow)
    prod = compile_or_exit("production-pattern", args.pattern)
    if prod.search(url.hostname):
        sys.exit(f"::error title=dast-scheduled::refusing to run an active scan against {url.hostname}: it matches "
                 f"production-pattern '{args.pattern}'. Active scans send attack payloads; target staging only.")
    if not allow.search(url.hostname):
        sys.exit(f"::error title=dast-scheduled::refusing to run an active scan against {url.hostname}: it does not match "
                 f"staging-pattern '{args.allow}'. Active scans send attack payloads; add the staging host to staging-pattern.")
    if args.origin_only and url.path not in ("", "/") or args.origin_only and (url.query or url.params):
        sys.exit(f"::error title=dast-scheduled::target-url '{args.target}' must be an origin (no path): the ZAP full "
                 "scan attacks every path on the host, so a path does not narrow it.")
    print(f"target host {url.hostname} matches staging-pattern and not production-pattern; scanning")


if __name__ == "__main__":
    main()
