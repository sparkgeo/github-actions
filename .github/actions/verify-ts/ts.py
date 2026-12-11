#!/usr/bin/env python3
"""TypeScript / JavaScript census (verify-brief.yml step "TypeScript /
JavaScript", issue #125's sibling #127).

Usage: ts.py --art DIR --tsc-rc N [--map verify-map.json] [--high-risk-globs "g1 g2"] [--prefix sub/dir/]

Reads DIR/changed-ts.txt and DIR/tsc.txt (paths relative to the project) and
writes DIR/ts.json with the brief's fields: tsc, tsc_errors_all,
tsc_errors_changed, changed, test_files, property_files, schema_files. Errors
in changed files vs pre-existing: only the former is this PR's problem. Adds
`high_risk` (changed non-test files on high-risk paths, from verify-map.json,
keyed by repository path, so --prefix is the project's path in the repository,
or the gitignore-style HIGH_RISK_GLOBS fallback shared with verify-map), `mapped` (changed non-test files on mapped
paths) and `high_risk_without_property` (of those high-risk files, the ones no
fast-check test file in the project imports by a relative path). Stdlib only.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

# -I leaves the script directory off sys.path; riskglobs.py is stdlib only
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "verify-map"))
from riskglobs import HIGH_RISK_GLOBS, glob_match  # noqa: E402

TEST_RE = re.compile(r"\.(test|spec)\.[tj]sx?$")
FC_RE = re.compile(r"fc\.(assert|property|asyncProperty|check)")
IMPORT_RE = re.compile(r"""(?:\bfrom|\bimport\(?|\brequire\()\s*['"]([^'"]+)['"]""")
EXT_RE = re.compile(r"\.[mc]?[jt]sx?$")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def read(p):
    try:
        with open(_contained(p), encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except (OSError, SystemExit):  # a symlink out of the workspace reads as missing
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--art", required=True)
    ap.add_argument("--tsc-rc", type=int, required=True, help="-1: no tsconfig.json")
    ap.add_argument("--map", default="")
    ap.add_argument("--high-risk-globs", default="")
    ap.add_argument("--prefix", default="", help="the project's repository-relative directory, with a trailing slash")
    args = ap.parse_args()
    art, tsc = args.art, args.tsc_rc
    floor = (args.high_risk_globs or HIGH_RISK_GLOBS).split()
    globs, map_files, fallback = floor, {}, True
    if args.map and os.path.isfile(args.map):
        with open(_contained(args.map), encoding="utf-8") as fh:
            m = json.load(fh)
        map_files, fallback = m.get("files", {}), bool(m.get("fallback", True))
        if m.get("high_risk_globs"):
            globs = floor + list(m["high_risk_globs"])

    def entry(f):
        # map.json keys are repository-relative; f is relative to the project
        return map_files.get(args.prefix + f)

    changed = [l.strip() for l in read(f"{art}/changed-ts.txt").splitlines() if l.strip()]
    changed_set = set(changed)
    errs_all, errs_changed = 0, 0
    for l in read(f"{art}/tsc.txt").splitlines():
        m = re.match(r"^(.+?)\(\d+,\d+\): error TS\d+", l)
        if m:
            errs_all += 1
            if m.group(1) in changed_set:
                errs_changed += 1
    tests = [f for f in changed if TEST_RE.search(f)]
    prop = [f for f in tests if os.path.isfile(f) and FC_RE.search(read(f))]
    sources = [f for f in changed if f not in tests and os.path.isfile(f)]
    schema = [f for f in sources if re.search(r"\b(z\.object|z\.\w+\(|v\.object|valibot)", read(f))]
    # the map can come from the PR: it raises risk, never lowers a path below the floor globs
    high_risk = [f for f in sources if (entry(f) or {}).get("risk") == "high" or (not entry(f) and any(glob_match(args.prefix + f, g) for g in globs))
                 or any(glob_match(args.prefix + f, g) for g in floor)]
    mapped = [f for f in sources if (entry(f) or {}).get("mapped")]
    if fallback and not mapped:
        mapped = list(high_risk)
    # which project test files use fast-check, and which modules they import
    listed = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True).stdout.split()
    # modules each fast-check test imports, resolved from its relative
    # specifiers to extensionless project paths (src/geometry/index, not index)
    # shortcut: path aliases (tsconfig paths, `@/x`) are not resolved, so a test that only imports through one does not count
    imported = set()
    for t in listed:
        if not TEST_RE.search(t) or "node_modules/" in t:
            continue
        text = read(t)
        if not FC_RE.search(text):
            continue
        for spec in IMPORT_RE.findall(text):
            if spec.startswith("."):
                target = os.path.normpath(os.path.join(os.path.dirname(t), spec))
                imported.add(EXT_RE.sub("", target))

    def has_property(f):
        base = EXT_RE.sub("", os.path.normpath(f))
        return base in imported or (os.path.basename(base) == "index" and os.path.dirname(base) in imported)

    without = [f for f in high_risk if not has_property(f)]
    with open(f"{art}/ts.json", "w") as fh:
        json.dump({"tsc": tsc, "tsc_errors_all": errs_all, "tsc_errors_changed": errs_changed,
                   "changed": len(changed), "test_files": len(tests), "property_files": prop, "schema_files": len(schema),
                   "high_risk": high_risk, "mapped": mapped, "high_risk_without_property": without},
                  fh, indent=1)
    print(f"  tsc rc={tsc}: {errs_changed} error(s) in changed files ({errs_all} total); "
          f"{len(prop)}/{len(tests)} changed test file(s) use fast-check; {len(schema)} changed file(s) declare schemas; "
          f"{len(without)} high-risk file(s) with no fast-check property")
    return 0


if __name__ == "__main__":
    sys.exit(main())
