#!/usr/bin/env python3
"""Verification path map: validate verify.yml, resolve changed paths to rungs,
and check the PR body's verification table (issue #132).

Usage: check.py --changed changed.txt [--map verify.yml] [--schema verify.schema.json]
                [--high-risk-globs "g1 g2 ..."] [--pr-body body.md] [--require-table]
                [--output verify-map.json]

Runs in a virtualenv with PyYAML and jsonschema (requirements.txt). With no
verify.yml the HIGH_RISK_GLOBS fallback applies: every matching changed path is
high risk with no rung (adoption needs no config on day one). The list in
riskglobs.py is the source in this repository (the plan's verify-brief.yml has the same list);
docs/verification.md quotes it and tests/verify-map/run.sh checks they match.
Writes verify-map.json (keys in docs/verification.md section 6) for the
verify-*.yml workflows: per changed file its risk, rungs and tool, plus the
lists of high-risk paths with no rung. verify.yml comes from the pull request,
so it can raise risk but never lower it: a path matching --high-risk-globs (or
HIGH_RISK_GLOBS) stays high whatever its entry says, and the map's own
high_risk_globs add to that floor rather than replace it. With
--pr-body, the "## Verification" section must hold a non-empty table when
mapped paths changed; absent or empty fails with --require-table, warns
otherwise. Exit 1 on schema errors, on --require-table failures, and on a
changed high-risk path with no rung when --strict-high-risk.
"""

import argparse
import json
import os
import re
import sys
import tempfile

import yaml
from jsonschema import Draft202012Validator

# -I leaves the script directory off sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from riskglobs import HIGH_RISK_GLOBS, glob_match  # noqa: E402

EXT_TOOL = {".py": "python", ".go": "go", ".ts": "ts", ".tsx": "ts", ".js": "ts", ".jsx": "ts", ".mjs": "ts",
            ".dfy": "dafny", ".tla": "tla", ".als": "alloy", ".lean": "lean", ".rs": "rust"}


def esc(text):
    """Workflow-command data: one line, so a file name or YAML error cannot start a command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(text):
    """One markdown table cell: no pipe or backtick breaks the summary table."""
    return " ".join(str(text).split()).replace("|", "\\|").replace("`", "'")


def section(body, heading="## Verification"):
    lines, out, on = body.splitlines(), [], False
    for ln in lines:
        if ln.strip().lower().startswith(heading.lower()):
            on = True
            continue
        if on and re.match(r"^#{1,2}\s", ln):
            break
        if on:
            out.append(ln)
    return "\n".join(out)


SEPARATOR = re.compile(r"^\|?(\s*:?-+:?\s*\|)+\s*(:?-+:?\s*)?$")
PLACEHOLDER = re.compile(r"<[^>]*>|tbd|\?|-|`?path:line`?")
RUNG_WORD = r"(contract|property|fuzz target|dafny lemma|tla\+ invariant|lean theorem)"
TEMPLATE_RUNGS = re.compile(RUNG_WORD + r"( / " + RUNG_WORD + r")+")


def table_rows(text):
    """Filled data rows: header and separator lines skipped; a row counts when
    its criterion and its evidence are real, not the template's placeholders."""
    rows = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("|")]
    body = [r for r in rows[1:] if not SEPARATOR.match(r)]
    filled = []
    for r in body:
        cells = [c.strip() for c in r.strip("|").split("|")]
        if len(cells) < 2 or TEMPLATE_RUNGS.fullmatch(cells[1].lower()):
            continue
        if all(c and not PLACEHOLDER.fullmatch(c.lower()) for c in cells[:2]) and not (len(cells) > 2 and PLACEHOLDER.fullmatch(cells[2].lower())):
            filled.append(cells)
    return filled


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def load_map(path, schema_path, high_risk, errors):
    """Returns (entries, high_risk, fallback). Every problem with the map is an error."""
    if not os.path.exists(path):
        return [], high_risk, True
    try:
        with open(_contained(path), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except yaml.YAMLError as e:
        errors.append(f"{path}: not valid YAML: {str(e).splitlines()[0]}")
        return [], high_risk, False
    if schema_path and not os.path.exists(schema_path):
        errors.append(f"schema {schema_path} not found; {path} was not validated")
    elif schema_path:
        # Validate whatever was parsed: a list or scalar fails the schema's type: object.
        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
        for err in sorted(Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path)):
            where = "/".join(str(p) for p in err.absolute_path) or "(root)"
            errors.append(f"{path}: {where}: {err.message}")
    if not isinstance(doc, dict):
        errors.append(f"{path}: must be a mapping with a paths list, not {type(doc).__name__}")
        return [], high_risk, False
    entries = [e for e in (doc.get("paths") or []) if isinstance(e, dict) and isinstance(e.get("glob"), str) and e["glob"]]
    # The map's globs add to the trusted floor; an empty list no longer removes it.
    if isinstance(doc.get("high_risk_globs"), list):
        high_risk = list(dict.fromkeys(high_risk + [str(g) for g in doc["high_risk_globs"]]))
    return entries, high_risk, False


def resolve(changed, entries, high_risk, floor=()):
    """Per changed file: the longest matching map glob, else the fallback globs.
    A path on the trusted floor globs is high whatever its map entry says."""
    files = {}
    for f in changed:
        tool = EXT_TOOL.get(os.path.splitext(f)[1])
        hits = [e for e in entries if glob_match(f, e["glob"])]
        if hits:
            e = max(hits, key=lambda e: len(e["glob"]))
            risk = "high" if any(glob_match(f, g) for g in floor) else e.get("risk", "medium")
            files[f] = {"glob": e["glob"], "risk": risk, "rungs": list(e.get("rungs") or []),
                        "tool": e.get("tool") or tool, "mapped": True}
        else:
            risk = "high" if any(glob_match(f, g) for g in high_risk) else None
            files[f] = {"glob": None, "risk": risk, "rungs": [], "tool": tool, "mapped": False}
    return files


def covers_warnings(changed, entries):
    """Code a model `covers` changed while the model did not. Returns
    (warnings, stale_models): one warning string per covers glob, and one
    {"model", "code"} entry per model for verify-models.yml to check."""
    out, stale = [], []
    for e in entries:
        model_touched = any(glob_match(f, e["glob"]) for f in changed)
        code = set()
        for cg in e.get("covers", []) or []:
            touched = [f for f in changed if glob_match(f, cg)]
            if touched and not model_touched:
                out.append(f"{', '.join(touched[:3])} changed but the model {e['glob']} did not")
                code.update(touched)
        if code:
            stale.append({"model": e["glob"], "code": sorted(code)})
    return out, stale


def summary_text(changed, files, mapped, bare, fallback, table, errors, warnings):
    lines = [f"## Verification map: {len(changed)} changed file(s), {len(mapped)} on mapped paths, {len(bare)} high-risk with no rung"
             + (" (no verify.yml: HIGH_RISK_GLOBS fallback)" if fallback else ""), ""]
    if files:
        lines += ["| File | Risk | Rungs | Tool |", "|---|---|---|---|"]
        lines += [f"| `{cell(f)}` | {m['risk'] or '-'} | {', '.join(m['rungs']) or ('**none**' if m['risk'] == 'high' else '-')} | {m['tool'] or '-'} |"
                  for f, m in sorted(files.items(), key=lambda kv: (kv[1]['risk'] != 'high', kv[0]))[:60]]
    if table is not None:
        lines += ["", f"PR body verification table: {table} filled row(s)."]
    if errors:
        lines += ["", "### Errors", ""] + [f"- {cell(e)}" for e in errors]
    if warnings:
        lines += ["", "### Advisory", ""] + [f"- {cell(w)}" for w in warnings]
    lines += ["", "Rungs and verdicts: docs/verification.md."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--changed", required=True)
    ap.add_argument("--map", default="verify.yml")
    ap.add_argument("--schema", default="")
    ap.add_argument("--high-risk-globs", default="")
    ap.add_argument("--pr-body", default="")
    ap.add_argument("--require-table", action="store_true")
    ap.add_argument("--strict-high-risk", action="store_true")
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    errors, warnings = [], []
    with open(args.changed, encoding="utf-8") as fh:
        changed = [ln.strip() for ln in fh if ln.strip()]
    floor = (args.high_risk_globs or HIGH_RISK_GLOBS).split()
    entries, high_risk, fallback = load_map(args.map, args.schema, floor, errors)
    files = resolve(changed, entries, high_risk, floor)
    bare = sorted(f for f, m in files.items() if m["risk"] == "high" and not m["rungs"])
    mapped = sorted(f for f, m in files.items() if m["mapped"])
    where = "the HIGH_RISK_GLOBS fallback (no verify.yml)" if fallback else args.map
    for f in bare:
        (errors if args.strict_high_risk else warnings).append(f"{f}: high-risk path with no rung in {where}")
    covers, stale = covers_warnings(changed, entries)
    warnings += covers

    table = None  # None: no PR body to check; otherwise the filled-row count
    if args.pr_body and os.path.exists(args.pr_body):
        with open(args.pr_body, encoding="utf-8") as fh:
            table = len(table_rows(section(fh.read())))
        if mapped and not table:
            (errors if args.require_table else warnings).append(
                f"{len(mapped)} mapped path(s) changed but the PR body's \"## Verification\" table is missing or empty: cite the contract, property, model or proof per acceptance criterion")

    for e in errors:
        print(f"::error title=verify-map::{esc(e)}")
    for w in warnings:
        print(f"::warning title=verify-map::{esc(w)}")
    text = summary_text(changed, files, mapped, bare, fallback, table, errors, warnings)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"mapped-count={len(mapped)}\nbare-high-risk-count={len(bare)}\nerror-count={len(errors)}\nfallback={str(fallback).lower()}\n")
    if args.output:
        by_tool = {}
        for f in mapped:
            if files[f]["tool"]:
                by_tool.setdefault(files[f]["tool"], []).append(f)
        # Contract for the verify-*.yml workflows: docs/verification.md section 6.
        with open(args.output, "w") as fh:
            json.dump({"version": 1, "fallback": fallback, "high_risk_globs": high_risk, "files": files, "mapped": mapped,
                       "bare_high_risk": bare, "table_rows": table, "errors": errors, "warnings": warnings,
                       "stale_models": stale, "by_tool": dict(sorted(by_tool.items())),
                       "by_rung": {r: sorted(f for f in mapped if r in files[f]["rungs"])
                                   for r in sorted({r for f in mapped for r in files[f]["rungs"]})}}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
