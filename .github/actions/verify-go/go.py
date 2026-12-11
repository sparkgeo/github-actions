#!/usr/bin/env python3
"""Go census (verify-brief.yml step "Go", issue #126).

Usage: go.py --art DIR [--map verify-map.json] [--high-risk-globs "g1 g2"] [--prefix sub/dir/]

Reads from DIR: status/{vet,staticcheck,nilaway,errcheck} exit codes, the
matching go-*.txt outputs, fuzzcover.json (fuzzcover.go), fuzz-run.txt (one
"<pkg> <target>" per target run), fuzz-status.txt ("<pkg> <target> <rc>"),
fuzz-skipped.txt (targets over the fuzz budget), gremlins-status.txt ("<pkg> <rc>"), crashers.txt (new files under testdata/fuzz
after the per-PR fuzz), changed.txt and changed-go.txt (paths relative to the
module root). Writes DIR/go.json with the brief's fields (vet, staticcheck,
nilaway, vet_lines, staticcheck_lines, nilaway_lines, fuzz_targets, crashers,
property_files) plus errcheck, the mapped exported functions no Fuzz* target
calls, high-risk packages with no rapid/quick property, corpus-hygiene
violations (a committed testdata/fuzz/<Name>/ entry whose Name is not a Fuzz*
target of that package, or whose file is not a `go test fuzz v1` corpus file)
and a reproduction command per crasher. Stdlib only.
"""

import argparse
import json
import os
import re
import sys
import tempfile

# -I leaves the script directory off sys.path; riskglobs.py is stdlib only
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "verify-map"))
from riskglobs import HIGH_RISK_GLOBS, glob_match  # noqa: E402

CORPUS_RE = re.compile(r"^(?:(?P<pkg>.+)/)?testdata/fuzz/(?P<target>[^/]+)/(?P<file>[^/]+)$")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def read_lines(p):
    try:
        with open(_contained(p), encoding="utf-8", errors="ignore") as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []


def status(art, name):
    try:
        with open(_contained(f"{art}/status/{name}", art)) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def count(p):
    return sum(1 for l in read_lines(p) if not l.startswith("#"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--art", required=True)
    ap.add_argument("--map", default="")
    ap.add_argument("--high-risk-globs", default="")
    ap.add_argument("--prefix", default="", help="the module's repository-relative directory, with a trailing slash")
    args = ap.parse_args()
    art = args.art
    globs = (args.high_risk_globs or HIGH_RISK_GLOBS).split()
    map_files = {}
    if args.map and os.path.isfile(args.map):
        with open(args.map, encoding="utf-8") as fh:
            m = json.load(fh)
        map_files = m.get("files", {})
        if m.get("high_risk_globs"):
            globs = list(m["high_risk_globs"])

    def entry(f):
        # map keys are repository paths; f is relative to the module root
        return map_files.get(args.prefix + f)

    try:
        with open(f"{art}/fuzzcover.json", encoding="utf-8") as fh:
            cover = json.load(fh)
    except (OSError, ValueError):
        cover = []
    targets_by_pkg = {p["dir"]: set(p["fuzz_targets"]) for p in cover}
    sources = [f for f in read_lines(f"{art}/changed-go.txt") if not f.endswith("_test.go")]
    hr_pkgs = sorted({os.path.dirname(f) or "." for f in sources
                      if (entry(f) or {}).get("risk") == "high" or (not entry(f) and any(glob_match(args.prefix + f, g) for g in globs))})
    props = {p["dir"]: p["property_files"] for p in cover}
    without_property = [d for d in hr_pkgs if not props.get(d)]
    uncovered = [{"dir": p["dir"], "name": fn["name"], "file": fn["file"], "line": fn["line"]}
                 for p in cover for fn in p["functions"] if fn["name"] in p["uncovered"]]

    hygiene = []
    for f in read_lines(f"{art}/changed.txt"):
        m = CORPUS_RE.match(f)
        if not m:
            continue
        pkg = m.group("pkg") or "."
        if m.group("target") not in targets_by_pkg.get(pkg, set()):
            hygiene.append(f"{f}: no Fuzz target {m.group('target')} in package {pkg}")
        elif os.path.isfile(f):
            with open(f, encoding="utf-8", errors="ignore") as fh:
                head = fh.readline().strip()
            if head != "go test fuzz v1":
                hygiene.append(f"{f}: not a go test fuzz v1 corpus file")

    crashers = []
    for f in read_lines(f"{art}/crashers.txt"):
        m = CORPUS_RE.match(f)
        pkg, target, name = (m.group("pkg") or ".", m.group("target"), m.group("file")) if m else (".", "?", os.path.basename(f))
        crashers.append({"file": f, "package": pkg, "target": target,
                         "reproduce": f"go test -run='^{target}/{name}$' ./{pkg if pkg != '.' else ''}".rstrip("/")})
    run = read_lines(f"{art}/fuzz-run.txt")
    crashed = {(c["package"], c["target"]) for c in crashers}
    # a non-zero exit with no crasher: a failing seed, a build error or the safety timeout
    fuzz_errors = []
    for line in read_lines(f"{art}/fuzz-status.txt"):
        pkg, target, rc = line.rsplit(" ", 2)
        if rc != "0" and (pkg, target) not in crashed:
            fuzz_errors.append({"package": pkg, "target": target, "rc": rc,
                                "reason": "killed by the safety timeout" if rc == "124" else "failed without a new crasher (failing seed or build error)"})
    fuzz_skipped = read_lines(f"{art}/fuzz-skipped.txt")
    gremlins_incomplete = [dict(zip(("package", "rc"), line.rsplit(" ", 1)))
                           for line in read_lines(f"{art}/gremlins-status.txt") if not line.endswith(" 0")]
    go = {"vet": status(art, "vet"), "staticcheck": status(art, "staticcheck"), "nilaway": status(art, "nilaway"),
          "errcheck": status(art, "errcheck"),
          "vet_lines": count(f"{art}/go-vet.txt"), "staticcheck_lines": count(f"{art}/go-staticcheck.txt"),
          "nilaway_lines": count(f"{art}/go-nilaway.txt"), "errcheck_lines": count(f"{art}/go-errcheck.txt"),
          "fuzz_targets": len(run), "crashers": [c["file"] for c in crashers], "crasher_details": crashers,
          "fuzz_errors": fuzz_errors, "fuzz_skipped": fuzz_skipped, "gremlins_incomplete": gremlins_incomplete,
          "property_files": sum(len(v) for v in props.values()),
          "packages": len(cover), "uncovered": uncovered, "high_risk_packages": hr_pkgs,
          "high_risk_without_property": without_property, "hygiene": hygiene,
          "mapped_packages": len({os.path.dirname(f) or "." for f in read_lines(f"{art}/mapped.txt")})}
    with open(f"{art}/go.json", "w") as fh:
        json.dump(go, fh, indent=1)
    print(f"  vet={go['vet']} staticcheck={go['staticcheck']} nilaway={go['nilaway']} errcheck={go['errcheck']}; "
          f"{go['fuzz_targets']} fuzz target(s), {len(crashers)} crasher(s), {go['property_files']} property test file(s); "
          f"{len(uncovered)} mapped function(s) without a fuzz target")
    return 0


if __name__ == "__main__":
    sys.exit(main())
