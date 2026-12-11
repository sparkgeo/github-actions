#!/usr/bin/env python3
"""Privacy review gate (issue #121, plan Step 36 Standard).

Usage: gate.py --pr pr.json --reviews reviews.json --changed changed.txt
               [--members members.json | --reviewers login,login] [--privado report.json]
               [--privacy-paths GLOB,GLOB] [--ropa ropa.yml] [--pia-link-pattern REGEX]
               [--pia-heading "## Privacy impact"] [--label privacy-review] [--head-sha SHA]
               [--comment comment.md] [--output report.json]

Decides whether the PR needs privacy review (a changed path matches the
privacy paths or names a store from ropa.yml, the privado report lists a new
source, sink or destination, or the PR body's PIA section is filled in) and,
when it does, whether the review is complete: the label is present, a
privacy owner's latest review on the current head is an approval, and the
body carries a PIA link: a Markdown link or bare http(s) URL whose target
matches --pia-link-pattern, and when the target is a repository path, a .md
file the PR changes or the checkout holds (prose naming a path is not a
link). A privado signal that was asked for but is missing, or a report with
no baseline, triggers review: new flows could not be ruled out.
Exit 1 when triggered and incomplete. Values from
the PR body are never echoed beyond the matched link. Standard library only.
"""

import argparse
import json
import os
import re
import sys
import tempfile
from urllib.parse import urlparse


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


DEFAULT_PATHS = "**/migrations/**,**/models/**,**/schemas/**,**/schema/**,**/*.sql"  # plus --ropa and --retention


# Same translation as presidio/scan.py and verify-map/riskglobs.py (each action is self-contained);
# case-sensitive here because consumer paths are.
def glob_match(path, pattern):
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"; i += 3; continue
        if pattern.startswith("**", i):
            out += ".*"; i += 2; continue
        c = pattern[i]
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return re.fullmatch(out, path) is not None


def load(path, default=None):
    if not path or not os.path.exists(path):
        return default
    with open(_contained(path), encoding="utf-8") as fh:
        return json.load(fh)


ITEM = re.compile(r"""-\s*(?:"([^"]+)"|'([^']+)'|([^\s#'"]+))\s*(?:#.*)?$""")


def ropa_stores(path):
    """Store ids under any `stores:` key of ropa.yml, without a YAML parser.

    shortcut: handles the flow list (one or several lines) and block list forms
    docs/ropa.md uses; anchors, aliases and other YAML forms yield no stores, and
    main() warns when ropa.yml exists but nothing parsed.
    """
    if not path or not os.path.exists(path):
        return set()
    ids, mode, flow = set(), None, ""
    for line in open(path, encoding="utf-8"):
        s = line.split(" #", 1)[0].strip()
        if mode == "flow":
            flow += " " + s
            if "]" in s:
                mode = None
                ids.update(x.strip().strip("'\"") for x in flow.split("]", 1)[0].split(","))
            continue
        m = re.match(r"stores:\s*\[(.*)$", s)
        if m:
            flow, mode = m.group(1), "flow"
            if "]" in flow:
                mode = None
                ids.update(x.strip().strip("'\"") for x in flow.split("]", 1)[0].split(","))
            continue
        if re.match(r"stores:\s*$", s):
            mode = "block"
            continue
        if mode == "block":
            if not s:  # a blank or comment line inside the list
                continue
            m = ITEM.match(s)  # `- id: x` (next activity) has `: ` and does not match
            if m:
                ids.add(next(g for g in m.groups() if g))
            else:
                mode = None
    return {i for i in ids if i}


def store_patterns(stores):
    """One regex per ropa.yml store: the whole id as a token, or its Terraform resource block.

    A `stack:id` store matches on the id; a module address (`module.db.aws_rds_cluster.main[0]`)
    also matches its own `resource` block, found by the last two parts.
    """
    pats = {}
    for s in stores:
        rid = s.rsplit(":", 1)[-1]
        alts = [r"(?<![\w.])" + re.escape(rid) + r"(?!\w)"]
        m = re.search(r"(?:^|\.)([A-Za-z0-9_]+)\.([A-Za-z0-9_-]+)(?:\[[^\]]*\])?$", rid)
        if m:
            alts.append(r'resource\s+"%s"\s+"%s"' % (re.escape(m.group(1)), re.escape(m.group(2))))
        pats[s] = re.compile("|".join(alts))
    return pats


def section(body, heading):
    """Text under a markdown heading until the next heading of the same or higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    lines, out, on = body.splitlines(), [], False
    for ln in lines:
        if ln.strip().lower() == heading.strip().lower():
            on = True
            continue
        if on and re.match(r"^#{1,%d}\s" % level, ln):
            break
        if on:
            out.append(ln)
    return "\n".join(out).strip()


# A Markdown link's target, or a bare http(s) URL.
LINK = re.compile(r"""\[[^\]]*\]\(\s*<?([^\s<>()]+)>?[^)]*\)|(https?://[^\s<>()\[\]`'"]+)""")


def pia_link(body, pattern, changed):
    """The first link outside HTML comments whose target matches pattern and resolves: an http(s) URL with a
    host, or a repository .md path (no ..) that the PR changes or the checkout holds."""
    for m in LINK.finditer(re.sub(r"<!--.*?-->", "", body, flags=re.S)):
        target = m.group(1) or m.group(2)
        if not pattern.search(target):
            continue
        if re.match(r"(?i)https?://", target):
            if urlparse(target).hostname:
                return target
            continue
        if ":" in target.split("/", 1)[0]:
            continue  # another scheme (javascript:, file:)
        path = re.sub(r"^(?:\./|/)+", "", re.split(r"[#?]", target, 1)[0])
        if path.endswith(".md") and ".." not in path.split("/") and (path in changed or os.path.isfile(path)):
            return target
    return None


def filled(text):
    t = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    t = re.sub(r"\[[ xX]\]", "", t)
    t = re.sub(r"(?i)\b(n/?a|none|not applicable|tbd|no (?:changes? to |new )?personal(?: or location)? data(?: handling)?(?: changes?)?)\b\.?", "", t)
    return len(re.sub(r"[\s|\-:*_>]+", "", t)) >= 20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pr", required=True)
    ap.add_argument("--reviews", required=True)
    ap.add_argument("--changed", required=True)
    ap.add_argument("--members", default="")
    ap.add_argument("--reviewers", default="")
    ap.add_argument("--privado", default="")
    ap.add_argument("--privacy-paths", default="")
    ap.add_argument("--ropa", default="ropa.yml")
    ap.add_argument("--retention", default="retention.yml")
    ap.add_argument("--pia-link-pattern", default=r"docs/pia/")
    ap.add_argument("--pia-heading", default="## Privacy impact")
    ap.add_argument("--label", default="privacy-review")
    ap.add_argument("--head-sha", default="")
    ap.add_argument("--owner", default="")
    ap.add_argument("--comment", default="")
    ap.add_argument("--output", default="")
    ap.add_argument("--privado-unavailable", action="store_true",
                    help="the privado signal was asked for but no report exists for this head")
    args = ap.parse_args()
    if not args.pia_heading.lstrip().startswith("#"):
        print(f"::error title=privacy-review::pia-heading must be a markdown heading starting with '#', got {args.pia_heading!r}")
        return 2
    try:
        link_re = re.compile(args.pia_link_pattern)
    except re.error as e:
        print(f"::error title=privacy-review::pia-link-pattern is not a valid regex: {e}")
        return 2

    pr = load(args.pr, {}) or {}
    body = pr.get("body") or ""
    labels = {(l.get("name") if isinstance(l, dict) else l) for l in pr.get("labels", [])}
    head = args.head_sha or (pr.get("head") or {}).get("sha", "")
    with open(args.changed, encoding="utf-8") as fh:
        changed = [ln.strip() for ln in fh if ln.strip()]

    # 1. triggers
    paths = [p.strip() for p in (args.privacy_paths or f"{args.ropa},{args.retention},{DEFAULT_PATHS}").split(",") if p.strip()]
    store_ids = ropa_stores(args.ropa)
    if os.path.exists(args.ropa) and not store_ids:
        print(f"::warning title=privacy-review::{args.ropa} exists but no stores were read from it; IaC files naming a store do not trigger")
    stores = store_patterns(store_ids)
    hits = {}
    for f in changed:
        for p in paths:
            if glob_match(f, p):
                hits[f] = f"matches {p}"
                break
        else:
            # shortcut: files over 1 MB (data dumps, GeoJSON) are not scanned; list their paths in privacy-paths if they matter.
            if stores and f.endswith((".tf", ".tofu", ".json", ".ts", ".py", ".yaml", ".yml")) and os.path.isfile(f) and os.path.getsize(f) <= 1_000_000:
                try:
                    text = open(f, encoding="utf-8", errors="ignore").read()
                except OSError:
                    text = ""
                named = [s for s, rx in stores.items() if rx.search(text)]
                if named:
                    hits[f] = f"defines store {', '.join(sorted(named)[:3])} from ropa.yml"
    report = load(args.privado, None)
    new = (report or {}).get("new", {}) if report else {}
    privado_new = []
    if report:
        privado_new += [f"data element {x}" for x in new.get("sources", [])]
        privado_new += [f"third-party destination {x}" for x in new.get("destinations", [])]
        privado_new += [f"{cat.replace('_', ' ')} sink {x}" for cat, items in (new.get("sinks") or {}).items() for x in items]
        # An existing element newly reaching an existing third party: report.py counts it as a new disclosure.
        privado_new += [f"data element {f[0]} newly sent to {f[1]}" for f in new.get("third_party_flows", []) if len(f) == 2]
    pia_text = section(body, args.pia_heading)
    self_declared = filled(pia_text)
    triggers = []
    if hits:
        triggers.append(f"{len(hits)} changed path(s) touch personal-data definitions")
    if privado_new:
        triggers.append(f"privado reports {len(privado_new)} new data flow item(s)")
    if self_declared:
        triggers.append(f"the PR body's {args.pia_heading.lstrip('# ')} section is filled in")
    # The privado signal was asked for: without a report, or without a baseline to diff, new flows are not ruled out.
    if args.privado_unavailable:
        triggers.append("no privado report for this head, so new data flows could not be checked")
    elif report and report.get("baseline") is False:
        triggers.append("the privado report has no baseline, so new data flows could not be diffed")
    triggered = bool(triggers)

    # 2. gate
    members = load(args.members, None)
    if members is not None:
        reviewers = {m.get("login").lower() for m in members if isinstance(m, dict) and m.get("login")}
    else:  # privacy-reviewers is a fallback only: it never widens a team that could be read
        reviewers = {r.strip().lower() for r in args.reviewers.split(",") if r.strip()}
    latest = {}
    for r in sorted(load(args.reviews, []) or [], key=lambda r: r.get("submitted_at", "")):
        if r.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[((r.get("user") or {}).get("login") or "").lower()] = r  # logins are case-insensitive
    # No head SHA means no approval can be shown to be for the current code: fail closed.
    approvals = [u for u, r in latest.items() if r.get("state") == "APPROVED" and u in reviewers and head and r.get("commit_id") == head]
    stale = [u for u, r in latest.items() if r.get("state") == "APPROVED" and u in reviewers and head and r.get("commit_id") != head]
    # The PR template's HTML comment names docs/pia/<activity>.md: only a link outside comments counts.
    link = pia_link(body, link_re, set(changed))
    missing = []
    if triggered:
        if args.label not in labels:
            missing.append(f"label `{args.label}`")
        if not reviewers:
            missing.append(f"a privacy reviewer list: the token cannot read the team `{args.owner or 'privacy-owner'}` (give `privacy-reviewers` or a token with members:read)")
        elif not approvals:
            missing.append(f"an approving review on the current head from a member of `{args.owner or 'privacy-owner'}`"
                           + (f" (approval by {', '.join(stale)} is for an earlier commit)" if stale else ""))
        if not link:
            missing.append(f"a PIA link in the PR body matching `{args.pia_link_pattern}` (a Markdown link or URL, not prose)")
    ok = not triggered or not missing

    lines = [f"## Privacy review gate: {'not required' if not triggered else ('complete' if ok else 'incomplete')}", ""]
    if triggered:
        lines += ["Triggered by:", ""] + [f"- {t}" for t in triggers]
        if hits:
            lines += [""] + [f"  - `{f}`: {why}" for f, why in sorted(hits.items())[:20]]
        if privado_new:
            lines += [""] + [f"  - {x}" for x in privado_new[:20]]
        lines += ["", "Required:", "",
                  f"- {'✅' if args.label in labels else '❌'} label `{args.label}`",
                  f"- {'✅' if approvals else '❌'} approving review on the current head from `{args.owner or 'the privacy owner'}`" + (f" ({', '.join(approvals)})" if approvals else ""),
                  f"- {'✅' if link else '❌'} PIA link in the PR body (`{args.pia_link_pattern}`)" + (f": `{link}`" if link else "")]
        if missing:
            lines += ["", "Missing: " + "; ".join(missing) + ".", "",
                      "Fill in the PIA template (https://github.com/sparkgeo/github-actions/blob/main/docs/pia-template.md) as `docs/pia/<activity>.md`, link it from the PR body, add the label and request the privacy owner's review; the check re-runs on each review."]
    else:
        lines += ["No changed path touches personal-data definitions, the data-flow report adds nothing, and the PIA section is empty."]
    if args.privado_unavailable:
        lines += ["", "Note: no privado report exists for this head yet, so new data flows were not checked. "
                  "Run this gate after `pii-dataflow` in the same workflow (`needs:`) so the report is there."]
    text = "\n".join(lines) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    print(text)
    if args.comment:
        with open(args.comment, "w") as fh:
            fh.write("<!-- privacy-review-gate -->\n" + text)
    if triggered and missing:
        print(f"::error title=privacy-review::privacy review incomplete: {'; '.join(missing)}")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"triggered={str(triggered).lower()}\ncomplete={str(ok).lower()}\nmissing-count={len(missing)}\n")
    if args.output:
        with open(args.output, "w") as fh:
            json.dump({"triggered": triggered, "triggers": triggers, "hits": hits, "privado_new": privado_new, "self_declared": self_declared,
                       "approvals": approvals, "stale": stale, "link": link, "missing": missing, "ok": ok}, fh, indent=1)
            fh.write("\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
