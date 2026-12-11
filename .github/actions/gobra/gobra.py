#!/usr/bin/env python3
"""Gobra output parser, brief and gate (issue #129).

Usage:
  gobra.py parse --log gobra-<pkg>.txt --package DIR --rc N --root PREFIX --output gobra-<pkg>.json
  gobra.py brief --art DIR [--fail-on-unsupported] [--gate]

parse: reads Gobra's log ("Error at: <file:line:col> message") and sorts each
error into a category:
  verification  Viper could not prove an obligation (postcondition, assertion,
                precondition of a call, permission, loop invariant);
  unsupported   Go that Gobra's parser or package loader does not accept
                (generics, an import it cannot resolve, a construct reported as
                not supported): restructure, or leave the package unmapped;
  typecheck     Gobra's type, ghost or property checks rejected the annotated
                program, or a parse error sits in a `//@` contract (or at
                EOF inside one): an annotation mistake.
Prints one ::error annotation per error (file prefixed with --root so it
points into the repository) and writes the package's JSON.
brief: merges gobra-*.json into gobra.json, writes verify-brief.md (first line
the <!-- verify-gobra --> marker the report job finds its comment by),
summary.json (only the fields this workflow owns per
policies/verification/summary.schema.json: gobra (0 when every package
verified, else 1), gobra_unsupported, strict, tool "gobra") and gate.json
(tier, fail, warn), and gates: verification and typecheck errors block;
unsupported blocks with --fail-on-unsupported, else warns. A package listed
in packages.txt with no result, a scope error (scope-error.txt) or an
artefact that does not parse blocks. Stdlib only.
"""

import argparse
import json
import os
import re
import sys
import tempfile

ERR = re.compile(r"Error at: <(?P<file>[^:>]+):(?P<line>\d+):(?P<col>\d+)> (?P<msg>.*)$")
PARSE = re.compile(r"no viable alternative|mismatched input|extraneous input|token recognition error|missing '", re.I)
UNSUPPORTED = re.compile(r"Explicit qualifier could not be derived|No existing directory found for import path|"
                         r"\bnot supported\b|\bunsupported\b|not yet implemented", re.I)
TYPECHECK = re.compile(r":error: |type error|ghost error|property error", re.I)
MARKER = "<!-- verify-gobra -->"


def esc(text):
    """Workflow-command data: one line, so a message cannot start a command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    """Workflow-command property value (file=...): also escape ':' and ','."""
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """A markdown table cell: '|' would end it."""
    return text.replace("|", "\\|")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def in_annotation(paths, line):
    """A parse error on a `//@` line is an annotation mistake, not Go that
    Gobra cannot read. (A contract left open at the end of the file reports
    <EOF>; category() handles that.)"""
    for path in paths:
        try:
            # the path comes from Gobra's output: only files in the checked-out tree
            with open(_contained(path, os.getcwd()), encoding="utf-8", errors="ignore") as fh:
                lines = fh.read().split("\n")
        except (OSError, SystemExit):
            continue
        return 0 < line <= len(lines) and lines[line - 1].lstrip().startswith(("//@", "/*@"))
    return False


def category(msg, paths=(), line=0):
    # quoted source text ('isUnsupported(x)') must not pick the category
    bare = re.sub(r"'[^']*'", "''", msg)
    if PARSE.search(bare):
        return "typecheck" if ("<EOF>" in msg or in_annotation(paths, line)) else "unsupported"
    if UNSUPPORTED.search(bare):
        return "unsupported"
    if TYPECHECK.search(bare):
        return "typecheck"
    return "verification"


LOGLINE = re.compile(r"^\d\d:\d\d:\d\d\.\d+ \[")


def parse(a):
    errors = []
    with open(_contained(a.log), encoding="utf-8", errors="ignore") as fh:
        for l in fh:
            l = l.rstrip()
            m = ERR.search(l)
            if not m:
                # an error continues on the lines after it ("Assertion res > 0 might
                # not hold.", the source line) until the next log line or a blank
                if errors and not errors[-1].get("closed") and l.strip() and not LOGLINE.match(l):
                    if l.strip().strip("^"):
                        errors[-1]["detail"].append(l.strip())
                elif errors:
                    errors[-1]["closed"] = True
                continue
            d = m.groupdict()
            msg = re.sub(r"^\S+:\d+:\d+:error: ", "", d["msg"]).strip()
            e = {"file": os.path.join(a.root, d["file"]) if a.root else d["file"], "line": int(d["line"]), "col": int(d["col"]),
                 "category": category(d["msg"], (d["file"], os.path.join(a.root or "", d["file"])), int(d["line"])), "message": msg, "detail": []}
            errors.append(e)
    for e in errors:
        e.pop("closed", None)
        e["detail"] = " ".join(e["detail"])
        text = e["message"] + (f"\n{e['detail']}" if e["detail"] else "")
        print(f"::error file={prop(e['file'])},line={e['line']},col={e['col']},title=gobra {e['category']}::{esc(text[:400])}")
    if a.rc != 0 and not errors:
        errors.append({"file": a.package, "line": 1, "col": 1, "category": "typecheck", "detail": "",
                       "message": f"Gobra exited {a.rc} without a located error (see the log)"})
    out = {"package": a.package, "rc": a.rc, "errors": errors}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  {a.package}: rc={a.rc}, {len(errors)} error(s)")
    return 0


def brief(a):
    art = a.art
    unreadable = []

    def jload(path):
        """Present but unparseable -> None, recorded so the gate fails closed."""
        try:
            with open(_contained(path, art), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            unreadable.append(os.path.basename(path))
            return None

    pkgs = [x for x in (jload(os.path.join(art, f)) for f in sorted(os.listdir(art))
                        if f.startswith("gobra-") and f.endswith(".json")) if x is not None]
    # every package in scope must have a result: a crashed verify step leaves none
    try:
        with open(_contained(f"{art}/packages.txt", art), encoding="utf-8") as fh:
            wanted = [l.strip() for l in fh if l.strip()]
    except FileNotFoundError:
        wanted = []
    done = {p["package"] for p in pkgs}
    skipped = set()
    try:
        with open(_contained(f"{art}/skipped.txt", art), encoding="utf-8") as fh:
            skipped = {l.strip() for l in fh if l.strip()}
    except FileNotFoundError:
        pass
    no_result = [p for p in wanted if p not in done and p not in skipped]
    try:
        with open(_contained(f"{art}/scope-error.txt", art), encoding="utf-8") as fh:
            scope_errors = [l.strip() for l in fh if l.strip()]
    except FileNotFoundError:
        scope_errors = []
    with open(_contained(f"{art}/gobra.json", art), "w") as fh:
        json.dump(pkgs, fh, indent=1)
    errs = [dict(e, package=p["package"]) for p in pkgs for e in p["errors"]]
    by = {c: [e for e in errs if e["category"] == c] for c in ("verification", "unsupported", "typecheck")}
    M = [MARKER, "## Verification brief (Gobra)", ""]
    if not pkgs and not no_result:
        M += ["No changed package carries the `gobra` rung.", ""]
    else:
        M += ["| Package | Result |", "|---|---|"]
        M += [f"| `{p['package']}` | " + ("verified" if p["rc"] == 0 and not p["errors"] else
                                       "**" + ", ".join(f"{sum(1 for e in p['errors'] if e['category'] == c)} {c}"
                                                       for c in by if any(e['category'] == c for e in p['errors'])) + "**") + " |"
              for p in pkgs]
        M += [f"| `{cell(p)}` | **no result** |" for p in no_result]
        M += [""]
        if errs:
            M += ["| Where | Category | Message |", "|---|---|---|"]
            M += [f"| `{cell(e['file'])}:{e['line']}` | {e['category']} | {cell((e['message'] + ' ' + e.get('detail', '')).strip()[:200])} |"
                  for e in errs[:25]]
            M += [""]
        if by["unsupported"]:
            M += ["> **unsupported**: Gobra's parser or loader does not accept this Go (generics, an import it cannot "
                  "resolve, reflection). Move the verified core into a package that avoids it, or drop the `gobra` rung "
                  "for the path. Nothing in that package was verified.", ""]
        if by["typecheck"]:
            M += ["> **typecheck**: Gobra rejected the annotated program before verifying it: check the `//@` "
                  "annotations (ghost code may only call `pure` functions) or the construct named.", ""]
    M += ["> Gobra proofs cover the annotated package only, under Gobra's model of Go; calls into unannotated "
          "packages are trusted.", "", "Rungs and verdicts: docs/verification.md."]
    with open(_contained(f"{art}/verify-brief.md", art), "w", encoding="utf-8") as fh:
        fh.write("\n".join(M) + "\n")
    fail, warn = [], []
    if by["verification"]:
        fail.append(f"{len(by['verification'])} Gobra verification error(s): an annotated contract does not hold")
    if by["typecheck"]:
        fail.append(f"{len(by['typecheck'])} Gobra type-check error(s) in annotated packages")
    if by["unsupported"]:
        (fail if a.fail_on_unsupported else warn).append(f"{len(by['unsupported'])} unsupported construct(s): those packages were not verified")
    if no_result:
        fail.append(f"no Gobra result for {', '.join(no_result)}: the verify step did not finish")
    fail += [f"scope: {e}" for e in scope_errors]
    if unreadable:
        fail.append(f"unreadable artefact(s) {', '.join(unreadable)}: a step crashed mid-write")
    if skipped:
        warn.append(f"mapped path(s) {', '.join(sorted(skipped))} no longer exist; not verified")
    # only the fields this workflow owns: counterexamples, unverified and
    # bare_high_risk belong to verify-python
    # the verdict, not the raw exit: advisory unsupported errors alone leave it 0,
    # so the `gobra` output always agrees with the Gate
    gobra = None if not pkgs and not no_result else (1 if fail else 0)
    summary = {"gobra": gobra, "gobra_unsupported": None if gobra is None else len(by["unsupported"]),
               "strict": True, "tool": "gobra"}
    with open(_contained(f"{art}/summary.json", art), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    # the workflow posts the brief first and gates on gate.json last
    with open(_contained(f"{art}/gate.json", art), "w") as fh:
        json.dump({"tier": "standard", "fail": fail, "warn": warn}, fh, indent=2)
        fh.write("\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"gobra={'' if gobra is None else gobra}\npackages={len(pkgs)}\n"
                     f"verification-errors={len(by['verification'])}\nunsupported={len(by['unsupported'])}\nblocking={len(fail)}\n")
    for w in warn:
        print(f"  warn: {w}")
        print(f"::warning title=verify-gobra::{esc(w)}")
    for f in fail:
        print(f"  FAIL: {f}")
        print(f"::error title=verify-gobra::{esc(f)}")
    print(f"\n{len(fail)} blocking, {len(warn)} advisory")
    return 1 if (a.gate and fail) else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse")
    p.add_argument("--log", required=True); p.add_argument("--package", required=True); p.add_argument("--rc", type=int, required=True)
    p.add_argument("--root", default=""); p.add_argument("--output", required=True)
    b = sub.add_parser("brief")
    b.add_argument("--art", required=True); b.add_argument("--fail-on-unsupported", action="store_true"); b.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    return {"parse": parse, "brief": brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
