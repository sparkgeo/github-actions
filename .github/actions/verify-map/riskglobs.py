#!/usr/bin/env python3
"""HIGH_RISK_GLOBS and the gitignore-style matcher, shared by verify-map's
check.py and verify-python's census.py (stdlib only, so the verify-python tool
venv can import it without PyYAML). docs/verification.md quotes the list and
tests/verify-map/run.sh checks they match.
"""

import functools
import re

HIGH_RISK_GLOBS = ("**/auth/** **/permissions/** **/billing/** **/payment*/** **/pricing/** **/crypto/** **/*secret* **/*token* "
                   "**/geometry/** **/geom/** **/crs/** **/projection*/** **/transform*/** **/tiles/** **/tile*/** **/index*/** "
                   "**/h3/** **/s2/** **/quadkey*")


@functools.lru_cache(maxsize=None)
def glob_regex(pattern):
    """Gitignore-style glob to a regex: `**/` spans zero or more directories,
    `**` anything, `*` and `?` stay inside one segment. A leading `/` anchors
    at the repo root and a trailing `/` is dropped. A pattern without a slash
    matches at any depth; `dir/**` also matches `dir` itself."""
    anchored = pattern.startswith("/")
    pattern = pattern.strip("/")
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"; i += 3; continue
        if pattern.startswith("**", i):
            out += ".*"; i += 2; continue
        c = pattern[i]
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    if "/" not in pattern and not anchored:
        out = "(?:.*/)?" + out
    if pattern.endswith("/**"):
        out = "(?:" + out + "|" + re.escape(pattern[:-3]) + ")"
    return re.compile(out)


def glob_match(path, pattern):
    """True when the pattern matches the path or one of its parent
    directories, as in .gitignore: `src/tiles` covers `src/tiles/a.py`."""
    rx, parts = glob_regex(pattern), path.split("/")
    return any(rx.fullmatch("/".join(parts[:n])) for n in range(len(parts), 0, -1))
