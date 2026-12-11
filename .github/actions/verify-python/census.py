#!/usr/bin/env python3
"""Contract census (verify-brief.yml step "Contract census", issue #125).

Usage: census.py --changed changed-py.txt [--diff changed.diff] [--prefix sub/dir/]
                 [--map verify-map.json] [--high-risk-globs "g1 g2"] --output census.json

Which changed public functions state a postcondition at all. A function with no
contract gives CrossHair nothing to refute, so this comes first. A function is
contracted when it carries an icontract or deal decorator (resolved through
the file's imports, so `@router.post` is not a contract), a PEP 316 docstring
(pre:/post:/inv: lines) or a trailing assert. With --diff (`git diff -U0`
output, paths relative to the working directory) only functions whose lines
the diff touches count as changed; without it every public function in a
changed file does. High risk comes from verify-map.json when present
(risk == "high", keyed by --prefix + path), else from the HIGH_RISK_GLOBS
fallback in verify-map's riskglobs.py; a path on --high-risk-globs (or
HIGH_RISK_GLOBS) is high either way, since the map can come from the PR. Calls into GEOS, PROJ, NumPy, GDAL,
rasterio or fiona are reported as an "opaque boundary": CrossHair cannot see
inside a C extension, so a "Not confirmed" on such a function is a boundary,
not a failure. Each row carries the function's line span (first decorator to
last line) so summary.py can match CrossHair's per-contract lines. Stdlib only.
"""

import argparse
import ast
import codecs
import json
import os
import re
import sys
import tempfile

# -I leaves the script directory off sys.path; riskglobs.py is stdlib only
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "verify-map"))
from riskglobs import HIGH_RISK_GLOBS, glob_match  # noqa: E402

CONTRACT_MODULES = {"icontract", "deal"}
CONTRACT_DECOS = {"require", "ensure", "invariant", "snapshot",       # icontract
                  "pre", "post", "ensure", "inv", "pure", "has", "raises", "safe", "reason"}  # deal
# C-extension packages CrossHair cannot trace into (the brief's "opaque boundary")
OPAQUE_MODULES = {"shapely", "pyproj", "numpy", "np", "osgeo", "gdal", "ogr", "osr", "rasterio", "fiona", "geos", "rtree", "scipy"}


def import_roots(tree):
    """Local name -> root module it was imported from."""
    alias = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                root = a.name.split(".")[0]
                alias[a.asname or root] = root
        elif isinstance(n, ast.ImportFrom) and n.module:
            root = n.module.split(".")[0]
            for a in n.names:
                alias[a.asname or a.name] = root
    return alias


def contract_deco(d, alias):
    """The contract kind of a decorator, or None: only icontract or deal names count."""
    d = d.func if isinstance(d, ast.Call) else d
    chain = []
    while isinstance(d, ast.Attribute):
        chain.append(d.attr)
        d = d.value
    if not isinstance(d, ast.Name):
        return None
    name = chain[0] if chain else d.id
    return name if alias.get(d.id) in CONTRACT_MODULES and name in CONTRACT_DECOS else None


def has_pep316(doc):
    return bool(doc) and any(l.strip().startswith(("pre:", "post:", "inv:")) for l in doc.splitlines())


def opaque_calls(alias, fn):
    """Names of C-extension modules the function calls, resolved through imports."""
    hits = set()
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        while isinstance(f, ast.Attribute):
            f = f.value
        name = getattr(f, "id", "")
        root = alias.get(name, name)
        if root in OPAQUE_MODULES:
            hits.add(root)
    return sorted(hits)


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def touched_lines(diff_path):
    """file -> list of (start, end) new-side line ranges from `git diff -U0`."""
    out, cur = {}, None
    with open(_contained(diff_path), encoding="utf-8", errors="ignore") as fh:
        for l in fh:
            if l.startswith("+++ "):
                cur = l[4:].rstrip("\n")
                if cur.startswith('"') and cur.endswith('"'):
                    # git C-quotes a name with non-ASCII, a quote or a backslash; unquoted, it matches the changed list
                    cur = codecs.escape_decode(cur[1:-1].encode("utf-8"))[0].decode("utf-8", "surrogateescape")
                cur = cur[2:] if cur.startswith("b/") else None if cur == "/dev/null" else cur
                continue
            m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", l)
            if m and cur:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                # a pure deletion (count 0) sits between lines start and start+1
                out.setdefault(cur, []).append((start, start + max(count, 1) - 1))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--changed", required=True)
    ap.add_argument("--diff", default="")
    ap.add_argument("--prefix", default="", help="working directory relative to the repository root, with a trailing /")
    ap.add_argument("--map", default="")
    ap.add_argument("--high-risk-globs", default="")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    floor = (args.high_risk_globs or HIGH_RISK_GLOBS).split()
    globs, map_files = floor, {}
    if args.map and os.path.isfile(args.map):
        with open(_contained(args.map), encoding="utf-8") as fh:
            m = json.load(fh)
        map_files = m.get("files", {})
        if m.get("high_risk_globs"):
            globs = floor + list(m["high_risk_globs"])
    touched = touched_lines(args.diff) if args.diff and os.path.isfile(args.diff) else None
    rows = []
    with open(args.changed, encoding="utf-8") as fh:
        changed = [l.strip() for l in fh if l.strip()]
    for f in changed:
        if not os.path.isfile(f):
            continue
        try:
            with open(f, encoding="utf-8", errors="ignore") as fh:
                tree = ast.parse(fh.read())
        except (SyntaxError, ValueError):
            continue
        repo_path = args.prefix + f        # verify-map.json keys and globs are repository-relative
        entry = map_files.get(repo_path)
        hr = entry["risk"] == "high" if entry else any(glob_match(repo_path, g) for g in globs)
        # the map is PR-writable before this step runs: it can raise risk, never lower the floor
        hr = hr or any(glob_match(repo_path, g) for g in floor)
        alias = import_roots(tree)
        for n in ast.walk(tree):
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) or n.name.startswith("_"):
                continue
            first = min([d.lineno for d in n.decorator_list] + [n.lineno])
            if touched is not None and not any(a <= n.end_lineno and b >= first for a, b in touched.get(f, [])):
                continue
            kinds = sorted({k for k in (contract_deco(d, alias) for d in n.decorator_list) if k})
            if has_pep316(ast.get_docstring(n)):
                kinds.append("PEP316")
            # a bare `assert` on the way out is the poor man's postcondition
            if any(isinstance(b, ast.Assert) for b in n.body[-2:]):
                kinds.append("assert")
            rows.append({"file": f, "line": n.lineno, "first_line": first, "end_line": n.end_lineno, "name": n.name,
                         "contracts": kinds, "high_risk": hr, "opaque": opaque_calls(alias, n)})
    with open(args.output, "w") as fh:
        json.dump(rows, fh, indent=1)
    c = sum(1 for r in rows if r["contracts"])
    h = sum(1 for r in rows if r["high_risk"] and not r["contracts"])
    o = sum(1 for r in rows if r["opaque"])
    print(f"  {len(rows)} public function(s) changed, {c} contracted, {h} uncontracted on high-risk paths, {o} crossing an opaque boundary")
    return 0


if __name__ == "__main__":
    sys.exit(main())
