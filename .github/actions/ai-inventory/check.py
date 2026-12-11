#!/usr/bin/env python3
"""AI agent and MCP configuration inventory check (issue #102).

Usage: check.py --root DIR --inventory docs/ai-agents.md --patterns FILE
                [--extra-patterns GLOB,GLOB] [--exclude DIR,DIR] [--output report.json]

Every file under --root that matches a pattern must be covered by one row
of the inventory table whose "Config path" glob matches it, and every row
must carry the registry fields SecOps plan Step 26 asks for: owner, class,
risk tier, lifecycle state and kill switch. A row in lifecycle state
"retired" must match no file. A row whose path matches no file is a warning
(stale), not an error. Exit 1 on any error. Standard library only; run with
python3 -I.

Inventory format: the first Markdown table in the file whose header row
(the line above a |---| separator) has a "Config path" column. Cells are
split on unescaped "|"; "\\|" is a literal pipe. Config path cells may hold
several globs separated by "<br>", ";" or ", ". Backticks are ignored in
every cell. Globs: "*" and "?" stay within one path segment, "**" crosses
segments; every other character, "[" included, is literal. Files are found
by walking --root (symlinks not followed), so hidden files count. A missing
--patterns file or inventory is an error (exit 2 for the patterns file).
"""

import argparse
import json
import os
import re
import sys
import tempfile


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


# The bundled patterns file lives in this action's own checkout, outside the workspace when used remotely.
_ROOTS = (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(),
          tempfile.gettempdir(), os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", ".."))


REQUIRED_COLUMNS = ["name", "config path", "provider", "class", "risk tier", "lifecycle state", "credential",
                    "permitted tools and data classes", "write access to production", "human approval required",
                    "owner", "kill switch", "dpa on file"]
MUST_BE_SET = ["owner", "class", "risk tier", "kill switch", "lifecycle state"]
ENUMS = {
    "class": {"on-behalf-of", "autonomous", "orchestrator", "guardian"},
    "risk tier": {"low", "medium", "high"},
    "lifecycle state": {"proposed", "active", "suspended", "retired"},
    "write access to production": {"yes", "no"},
    "human approval required": {"yes", "no"},
}
# Where the reusable workflows check out this repo's composites and policies;
# never part of the repository under test, so always excluded.
ALWAYS_EXCLUDED = [".sparkgeo-github-actions", ".sparkgeo-policies"]
# One choice per enum cell; "/" separates the choices so the row parses as is.
ROW_TEMPLATE = ("| <name> | `<config path>` | <provider> | on-behalf-of / autonomous / orchestrator / guardian | "
                "low / medium / high | proposed / active / suspended / retired | <GitHub App / OIDC / API key: SECRET_NAME> | "
                "<tools; data classes> | yes / no | yes / no | <team-x or user@sparkgeo.com> | "
                "<which key to revoke, which account to disable, who may; last drilled YYYY-MM-DD> | yes / no / n/a |")


def glob_to_regex(pattern):
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"; i += 3; continue
        if pattern.startswith("**", i):
            out += ".*"; i += 2; continue
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        else:
            out += re.escape(c)
        i += 1
    return re.compile("^" + out + "$")


def load_patterns(path, extra):
    pats = []
    if path:
        for line in open(_contained(path, *_ROOTS)):
            line = line.split("#", 1)[0].strip()
            if line:
                pats.append(line)
    pats += [p.strip() for p in (extra or "").split(",") if p.strip()]
    return pats


def excluded(rel, excludes):
    return any(rel == e or rel.startswith(e.rstrip("/") + "/") or f"/{e}/" in f"/{rel}/" for e in excludes)


def matched_files(root, patterns, excludes):
    # Same glob dialect as the inventory's Config path cells, so a file the
    # check finds is always one a row can cover. os.walk does not follow
    # symlinked directories, so a link loop cannot hang the job.
    regexes = [glob_to_regex(p) for p in patterns]
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        reldir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        reldir = "" if reldir == "." else reldir + "/"
        dirnames[:] = sorted(d for d in dirnames if not excluded(reldir + d, excludes))
        for name in filenames:
            rel = reldir + name
            if not excluded(rel, excludes) and any(rx.match(rel) for rx in regexes):
                found.append(rel)
    return sorted(found)


def split_row(line):
    """Cells of a Markdown table row; "\\|" is a literal pipe, not a cell border."""
    row = line.strip()
    row = row[1:] if row.startswith("|") else row
    row = row[:-1] if row.endswith("|") and not row.endswith("\\|") else row
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", row)]


def cell(r, col):
    return (r.get(col) or "").replace("`", "").strip()


def esc(text, prop=False):
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def parse_inventory(path):
    """Return (rows, errors). rows: list of dicts keyed by normalised header."""
    if not os.path.exists(path):
        return [], [f"inventory {path} does not exist"]
    lines = open(_contained(path)).read().split("\n")
    for i, line in enumerate(lines):
        is_header = (line.strip().startswith("|") and "config path" in line.lower()
                     and i + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1]))
        if is_header:
            headers = [h.strip("*").strip().lower() for h in split_row(line)]
            missing = [c for c in REQUIRED_COLUMNS if c not in headers]
            if missing:
                return [], [f"inventory table is missing the column(s): {', '.join(missing)}"]
            rows = []
            for j in range(i + 2, len(lines)):
                row = lines[j].strip()
                if not row.startswith("|"):
                    break
                cells = split_row(row)
                if len(cells) < len(headers):
                    cells += [""] * (len(headers) - len(cells))
                rows.append({"_line": j + 1, **dict(zip(headers, cells))})
            return rows, []
    return [], [f"{path} has no table with a \"Config path\" column"]


def cell_globs(cell):
    cell = cell.replace("`", "")
    parts = re.split(r"<br\s*/?>|;|,\s", cell)
    return [re.sub(r"^\.?/", "", p.strip()) for p in parts if p.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--inventory", default="docs/ai-agents.md")
    ap.add_argument("--patterns", required=True)
    ap.add_argument("--extra-patterns", default="")
    ap.add_argument("--exclude", default=".git,node_modules")
    ap.add_argument("--output")
    args = ap.parse_args()
    if not os.path.isfile(args.patterns):
        print(f"::error title=ai-inventory::{esc(f'pattern list {args.patterns} does not exist')}")
        return 2

    inv_path = os.path.join(args.root, args.inventory)
    rows, errors = parse_inventory(inv_path)
    warnings = []
    patterns = load_patterns(args.patterns, args.extra_patterns)
    if not patterns:
        print(f"::error title=ai-inventory::{esc(f'pattern list {args.patterns} holds no pattern')}")
        return 2
    excludes = [e.strip() for e in args.exclude.split(",") if e.strip()] + ALWAYS_EXCLUDED
    files = matched_files(args.root, patterns, excludes)

    compiled = []
    for r in rows:
        name = r.get("name") or f"row at line {r['_line']}"
        for col in MUST_BE_SET:
            v = cell(r, col).lower()
            if v in ("", "-", "\u2014", "tbd", "?", "n/a", "none") or (v.startswith("<") and v.endswith(">")):
                errors.append(f"{args.inventory}:{r['_line']}: {name}: \"{col}\" is empty")
        for col, allowed in ENUMS.items():
            val = cell(r, col).lower()
            if val and val not in allowed:
                errors.append(f"{args.inventory}:{r['_line']}: {name}: \"{col}\" is \"{r[col]}\", expected one of {', '.join(sorted(allowed))}")
        r["_globs"] = [(g, glob_to_regex(g)) for g in cell_globs(r.get("config path", ""))]
        broad = [g for g, rx in r["_globs"] if rx.match("a/b/c.x") and rx.match("x")]
        if broad:
            errors.append(f"{args.inventory}:{r['_line']}: {name}: \"config path\" {', '.join(broad)} covers every file; list the agent's own files")
        if not r["_globs"]:
            errors.append(f"{args.inventory}:{r['_line']}: {name}: \"config path\" is empty")
        compiled.append(r)

    coverage = {}
    for f in files:
        owners = [r for r in compiled if any(rx.match(f) for _, rx in r["_globs"])]
        active = [r for r in owners if cell(r, "lifecycle state").lower() != "retired"]
        retired = [r for r in owners if cell(r, "lifecycle state").lower() == "retired"]
        if retired:
            errors.append(f"{f}: matched by a retired row ({', '.join(r.get('name', '') for r in retired)}); a retired row must match no file: remove the file, narrow the row or re-activate it")
        if not active and not retired:
            errors.append(f"{f}: no inventory row covers it; add a row to {args.inventory}")
        coverage[f] = [r.get("name", "") for r in active]
    for r in compiled:
        if cell(r, "lifecycle state").lower() == "retired":
            continue
        if not any(rx.match(f) for f in files for _, rx in r["_globs"]):
            warnings.append(f"{args.inventory}:{r['_line']}: {r.get('name', '')}: config path matches no file (stale row?)")

    for e in errors:
        loc = ""
        m = re.match(r"^([^:]+):(\d+): ", e)
        if m:
            loc = f"file={esc(m.group(1), True)},line={m.group(2)},"
        print(f"::error {loc}title=ai-inventory::{esc(e)}")
    for w in warnings:
        print(f"::warning title=ai-inventory::{esc(w)}")

    summary = [f"## AI agent inventory: {len(files)} configuration file(s), {len(compiled)} row(s), {len(errors)} error(s), {len(warnings)} warning(s)", ""]
    if files:
        summary += ["| File | Covered by |", "|---|---|"] + [f"| `{f}` | {', '.join(coverage[f]) or '**none**'} |" for f in files]
    if errors:
        summary += ["", "### Errors", ""] + [f"- {e}" for e in errors]
        summary += ["", "Row template for a missing entry:", "", "```", ROW_TEMPLATE, "```"]
    if warnings:
        summary += ["", "### Warnings", ""] + [f"- {w}" for w in warnings]
    text = "\n".join(summary) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"file-count={len(files)}\nrow-count={len(compiled)}\nerror-count={len(errors)}\n")
    if args.output:
        with open(args.output, "w") as fh:
            json.dump({"files": coverage, "rows": [{k: v for k, v in r.items() if not k.startswith('_')} for r in compiled],
                       "errors": errors, "warnings": warnings}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
