#!/usr/bin/env python3
"""Org-wide asset register from per-repository inventories (issue #116).

Usage: rollup.py --inventories DIR --output-dir DIR [--org ORG] [--teams teams.yml]
                 [--stale-days 7] [--svg] [--now ISO8601]

--inventories holds one subdirectory per repository with the inventory.json
published by asset-inventory.yml, as collect.sh writes it: checksums already
verified, head.txt with the default branch's last commit time, and
collect.json with the repositories that were skipped. With --org the record's
repo is <org>/<directory name>, never the inventory's own `repo` field, so one
repository cannot file assets under another's name.

Writes assets.json, owners.md, unowned.md, data-classes.md, register.dot (and
register.svg with --svg when dot is installed), summary.md and SHA256SUMS.
An asset is unowned when it has tag violations or its owner is a team-* value
missing from the team list. Assets whose tags are known only after apply are
listed as pending, not as owned. Malformed inventories are skipped with a
warning and counted with the skipped repositories.
Exit 0 unless the team list or the arguments are unusable (exit 2).
Standard library only; run with python3 -I.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

TITLE = "asset-register"
MAX_ROWS = 50  # per summary list; the full lists are in the release assets
REQUIRED_FIELDS = {"id": str, "type": str, "name": str, "stack": str, "tags": dict, "tag_violations": list}


def load_inventory_module():
    """Escaping, grouping and the DOT/SVG renderers of the sibling asset-inventory composite."""
    sys.dont_write_bytecode = True  # keep __pycache__ out of the checkout
    path = Path(__file__).resolve().parent.parent / "asset-inventory" / "inventory.py"
    spec = importlib.util.spec_from_file_location("inventory", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


INV = load_inventory_module()
cell, code = INV.cell, INV.code


def warn(msg):
    # Workflow-command escaping, so a value from an inventory cannot end the line or start a new command.
    print(f"::warning title={TITLE}::" + str(msg).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))


def usage_error(msg):
    print(f"::error title={TITLE}::{msg}")
    sys.exit(2)


def parse_ts(value):
    try:
        return datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def load_teams(path):
    """Names under `teams:`; None when no file was given.

    Reads the subset of YAML the file uses: `teams: []`, a flow list
    (`teams: [a, b]`) or a block list of `- name` items, quoted or not, with
    comments. Anything else under `teams:` is a usage error, never an empty
    list, because an empty list switches the team check off.
    """
    if not path:
        return None
    try:
        lines = Path(path).read_text().splitlines()
    except OSError as e:
        usage_error(f"cannot read team list {path}: {e}")
    unquote = lambda s: s.strip().strip("'\"").strip()
    teams, in_list, seen = [], False, False
    for n, line in enumerate(lines, 1):
        text = line.split("#", 1)[0].rstrip()
        if not text.strip():
            continue
        m = re.match(r"^teams:\s*(.*)$", text)
        if m:
            seen, rest = True, m.group(1).strip()
            if rest.startswith("[") and rest.endswith("]"):
                teams = [unquote(t) for t in rest[1:-1].split(",") if unquote(t)]
            elif rest:
                usage_error(f"{path}:{n}: `teams:` must be a list")
            else:
                in_list = True
            continue
        item = re.match(r"^\s*-\s*(.+)$", text)
        if in_list and item:
            teams.append(unquote(item.group(1)))
        elif in_list:
            if not text.startswith((" ", "\t")):
                in_list = False
            else:
                usage_error(f"{path}:{n}: expected `- team-name` under `teams:`")
    if not seen:
        usage_error(f"{path}: no `teams:` key")
    if not teams:
        warn(f"team list {path} is empty: team-* owners are not checked")
    return teams


def invalid(inv):
    """Why an inventory cannot be merged, or None."""
    if not isinstance(inv, dict):
        return "not a JSON object"
    if not isinstance(inv.get("resources"), list):
        return "`resources` is not a list"
    for i, r in enumerate(inv["resources"]):
        if not isinstance(r, dict):
            return f"resources[{i}] is not an object"
        for field, typ in REQUIRED_FIELDS.items():
            if not isinstance(r.get(field), typ):
                return f"resources[{i}].{field} is missing or not a {typ.__name__}"
    return None


def load_inventories(root, org):
    """(repo, inventory, head commit time) per readable inventory; (repo, reason) per skipped one."""
    good, bad = [], []
    for path in sorted(Path(root).glob("*/inventory.json")):
        rel = path.relative_to(root).as_posix()
        repo = f"{org}/{path.parent.name}" if org else None
        try:
            with open(path) as f:
                inv = json.load(f)
        except (OSError, ValueError) as e:
            reason = f"{rel} unreadable: {e}"
        else:
            reason = invalid(inv)
            if not reason and not repo:
                repo = inv.get("repo") if isinstance(inv.get("repo"), str) else None
                reason = None if repo else "`repo` is missing"
        if reason:
            warn(f"{repo or rel}: {reason}; skipped")
            bad.append({"repo": repo or path.parent.name, "reason": reason})
            continue
        if org and inv.get("repo") != repo:
            warn(f"{repo}: inventory names repo {inv.get('repo')!r}; recorded as {repo}")
        head = path.parent / "head.txt"
        good.append((repo, inv, parse_ts(head.read_text().strip()) if head.is_file() else None))
    return good, bad


def unowned_reason(asset, teams):
    if asset["tag_violations"]:
        return "missing " + ", ".join(asset["tag_violations"])
    owner = str(asset["tags"].get("owner", ""))
    if teams and owner.startswith("team-") and owner not in teams:
        return f"owner {owner} is not in the team list"
    return None


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


def unowned_rows(assets):
    return [(cell(a["repo"]), code(a["id"]), code(a["tags"].get("owner")), cell(a["unowned_reason"])) for a in assets]


def capped(rows, more_in):
    extra = ["", f"{len(rows) - MAX_ROWS} more in {more_in}."] if len(rows) > MAX_ROWS else []
    return rows[:MAX_ROWS], extra


def write(path, text):
    with open(path, "w") as f:
        f.write(text if text.endswith("\n") else text + "\n")


def build(inventories, teams, stale_days, now):
    repos, assets = [], []
    for repo, inv, head in inventories:
        generated = parse_ts(inv.get("generated_at"))
        # An inventory is refreshed by a default-branch push, so a quiet repo is not stale: measure how far
        # it lags the branch's last commit. Without that time, fall back to its age.
        ref = head if head and generated and head > generated else (now if not head else generated)
        lag = (ref - generated).days if generated else None
        stale = lag is None or lag > stale_days
        if stale:
            what = f"{lag} days behind the default branch" if head else f"{lag} days old"
            warn(f"{repo} inventory is {what if lag is not None else 'of unknown age'} (stale after {stale_days})")
        repos.append({"repo": repo, "generated_at": inv.get("generated_at"),
                      "head_committed_at": head.strftime("%Y-%m-%dT%H:%M:%SZ") if head else None,
                      "stack_kind": inv.get("stack_kind"), "resources": len(inv["resources"]),
                      "violations": sum(1 for r in inv["resources"] if r["tag_violations"]),
                      "age_days": (now - generated).days if generated else None, "lag_days": lag, "stale": stale})
        for r in inv["resources"]:
            a = dict(r, repo=repo)
            a["unowned_reason"] = unowned_reason(a, teams)
            a["owner_pending"] = bool(r.get("tags_unknown")) and "owner" not in r["tags"] and not a["unowned_reason"]
            assets.append(a)
    repos.sort(key=lambda r: r["repo"])
    assets.sort(key=lambda a: (a["repo"], a["stack"], a["id"]))
    return repos, assets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventories", required=True)
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--org")
    ap.add_argument("--teams")
    ap.add_argument("--stale-days", type=int, default=7)
    ap.add_argument("--svg", action="store_true")
    ap.add_argument("--now")
    args = ap.parse_args()

    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc).replace(microsecond=0)
    if now is None:
        usage_error(f"--now {args.now!r} is not an ISO 8601 time")
    teams = load_teams(args.teams)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    collect = {}
    cpath = Path(args.inventories) / "collect.json"
    if cpath.is_file():
        try:
            collect = json.loads(cpath.read_text())
        except ValueError as e:
            warn(f"collect.json unreadable: {e}")
            collect = {"skipped": [{"repo": "(collection)", "reason": "collect.json unreadable"}]}
    inventories, bad = load_inventories(args.inventories, args.org)
    skipped = sorted((collect.get("skipped") or []) + bad, key=lambda s: str(s.get("repo")))
    repos, assets = build(inventories, teams, args.stale_days, now)
    if not repos:
        warn(f"no inventories found under {args.inventories}")
    unowned = [a for a in assets if a["unowned_reason"]]
    pending = [a for a in assets if a["owner_pending"]]
    stale_repos = [r for r in repos if r["stale"]]

    register = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "stale_days": args.stale_days,
        "teams_file": args.teams, "teams_checked": bool(teams),
        "collection": {k: collect.get(k) for k in ("org", "listed", "collected", "no_release")},
        "skipped": skipped, "repos": repos,
        "counts": {"repos": len(repos), "assets": len(assets), "unowned": len(unowned), "owner_pending": len(pending),
                   "stale_repos": len(stale_repos), "skipped": len(skipped)},
        "assets": assets,
    }
    with open(out / "assets.json", "w") as f:
        json.dump(register, f, indent=1)
        f.write("\n")

    counts = {}
    for a in assets:
        key = tuple(str(a["tags"].get(k, "(none)")) for k in ("owner", "project", "environment"))
        counts[key] = counts.get(key, 0) + 1
    write(out / "owners.md", "\n".join(
        ["# Assets by owner", "", f"Generated {register['generated_at']} from {len(repos)} repositories.", ""]
        + table(["Owner", "Project", "Environment", "Assets"],
                [(code(o), cell(p), cell(e), v) for (o, p, e), v in sorted(counts.items())])))

    write(out / "unowned.md", "\n".join(
        ["# Unowned assets", "", "Tag violations, or a team-* owner outside the team list. Each row needs an owner "
         "before the next audit. Fixes: docs/asset-inventory.md, \"Clearing the register\".", ""]
        + table(["Repo", "Resource", "Owner", "Reason"], unowned_rows(unowned))
        + (["", "## Owner known after apply", "", "New resources whose tags come from provider defaults; listed "
            "again once the next inventory sees them applied.", ""]
           + table(["Repo", "Resource"], [(cell(a["repo"]), code(a["id"])) for a in pending]) if pending else [])))

    sensitive = [a for a in assets if a["tags"].get("data-class") in ("confidential", "restricted")]
    write(out / "data-classes.md", "\n".join(
        ["# Confidential and restricted assets", "", "Feeds the storage-location inventory of the data classification policy.", ""]
        + table(["Repo", "Resource", "Type", "Data class", "Owner", "Stack", "Region"],
                [(cell(a["repo"]), code(a["id"]), cell(a["type"]), cell(a["tags"]["data-class"]), code(a["tags"].get("owner")),
                  cell(a["stack"]), cell(a.get("region") or "")) for a in sensitive])))

    # render_dot keys nodes by inventory.resource_key (stack:id) and labels them type + name, so prefixing the
    # repo onto stack and name keeps nodes from different repositories apart.
    labelled = [dict(a, name=f'{a["name"]} ({a["repo"].split("/")[-1]})', stack=a["repo"] + "/" + a["stack"]) for a in assets]
    write(out / "register.dot", INV.render_dot(labelled))
    if args.svg:
        INV.render_svg((out / "register.dot").read_text(), str(out / "register.svg"))

    summary = [f"## Asset register: {len(assets)} assets across {len(repos)} repos, {len(unowned)} unowned, "
               f"{len(stale_repos)} stale {'inventory' if len(stale_repos) == 1 else 'inventories'}, "
               f"{len(skipped)} skipped", ""]
    c = register["collection"]
    if c.get("listed") is not None:
        summary += [f"{c['listed']} repositories listed in {cell(c.get('org'))}: {c.get('collected')} inventories "
                    f"collected, {c.get('no_release')} without an `asset-inventory-latest` release.", ""]
    if not teams:
        summary += ["The team list is empty, so team-* owners were not checked.", ""]
    summary += table(["Repo", "Stack kind", "Resources", "Violations", "Days behind default branch", "Stale"],
                     [(cell(r["repo"]), cell(r["stack_kind"]), r["resources"], r["violations"],
                       r["lag_days"] if r["lag_days"] is not None else "unknown", "yes" if r["stale"] else "")
                      for r in repos])
    if skipped:
        rows, extra = capped([(cell(s.get("repo")), cell(s.get("reason"))) for s in skipped], "assets.json")
        summary += ["", "### Skipped", ""] + table(["Repo", "Reason"], rows) + extra
    if unowned:
        rows, extra = capped(unowned_rows(unowned), "unowned.md")
        summary += ["", "### Unowned", ""] + table(["Repo", "Resource", "Owner", "Reason"], rows) + extra
    if pending:
        summary += ["", f"{len(pending)} assets have an owner known only after apply (unowned.md)."]
    write(out / "summary.md", "\n".join(summary))

    with open(out / "SHA256SUMS", "w") as f:
        for name in ("assets.json", "owners.md", "unowned.md", "data-classes.md", "register.dot", "register.svg", "summary.md"):
            p = out / name
            if p.is_file():
                f.write(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {name}\n")

    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as f:
            f.write("\n".join(summary) + "\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"repo-count={len(repos)}\nunowned-count={len(unowned)}\nstale-count={len(stale_repos)}\n"
                    f"skipped-count={len(skipped)}\npending-count={len(pending)}\nteams-checked={str(bool(teams)).lower()}\n"
                    f"summary-path={out / 'summary.md'}\n")
    print(f"{TITLE}: {len(assets)} assets, {len(repos)} repos, {len(unowned)} unowned, "
          f"{len(stale_repos)} stale, {len(skipped)} skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
