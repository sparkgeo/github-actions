#!/usr/bin/env python3
"""Print the Terraform root modules under a directory, one path per line,
relative to it, for the tagging pass (issue #114).

Usage: tag-roots.py DIR

A root is a directory with *.tf or *.tf.json files that no other directory
under DIR calls as a local module (source = "./..." or "../..."). The tagging
rule must not lint a child module as its own root: there the root's provider
default_tags do not apply, so every resource would look untagged. Hidden
directories (.terraform, .git, .sparkgeo-github-actions) and node_modules are
skipped. Standard library only; run with python3 -I.
"""

import os
import re
import sys

LOCAL_SOURCE_RE = re.compile(r'^\s*"?source"?\s*[=:]\s*"(\.\.?/[^"]*)"', re.M)


def main():
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        print("usage: tag-roots.py DIR", file=sys.stderr)
        return 2
    top = os.path.realpath(sys.argv[1])
    dirs, called = set(), set()
    for root, subdirs, files in os.walk(top):
        subdirs[:] = sorted(d for d in subdirs if not d.startswith(".") and d != "node_modules")
        tf = [f for f in files if f.endswith((".tf", ".tf.json"))]
        if not tf:
            continue
        dirs.add(root)
        for name in tf:
            with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
                for src in LOCAL_SOURCE_RE.findall(f.read()):
                    called.add(os.path.realpath(os.path.join(root, src)))
    for d in sorted(dirs - called):
        print(os.path.relpath(d, top))
    return 0


if __name__ == "__main__":
    sys.exit(main())
