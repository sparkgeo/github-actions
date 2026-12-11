#!/usr/bin/env python3
"""Live-account drift against the org asset register (issue #117).

Usage: drift.py --live rows.json --register assets.json --output drift.json --report report.md
                [--account ID] [--required-tags owner,project,environment,data-class,exposure]

--live is `steampipe query --output json` of aws_tagging_resource (arn, name,
region, account_id, tags). --register is assets.json from the asset-register
roll-up. With --account only live rows of that account are read.

untagged:     live resources missing a required tag
unmanaged:    live resources that match no register record (service and name)
orphaned:     register records of this account that match no live resource
unmatchable:  register records that cannot be checked, with the reason

The Resource Groups Tagging API behind aws_tagging_resource lists only
resources that carry or once carried a tag. A resource never tagged is
invisible: it is in neither the untagged nor the unmanaged list, and a register
record with no tags is unmatchable rather than orphaned.

Exit 0 on findings, 2 on a usage error or an unusable input. Standard library
only; run with python3 -I.
"""

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


TITLE = "asset-drift"
# Mirrors policies/tags/standard.yml; tests/tagging/run.sh fails when it drifts.
DEFAULT_REQUIRED = "owner,project,environment,data-class,exposure"
MAX_ANNOTATIONS = 10   # GitHub shows 10 warnings per step; the rest go into one line
MAX_ROWS = 50          # per report list; the full lists are in drift.json
# Register type prefix to ARN service, where the two differ. Others: the
# OpenTofu aws_<service>_ word or the CloudFormation AWS::<Service>:: word.
SERVICE_ALIAS = {
    "db": "rds", "lb": "elasticloadbalancing", "alb": "elasticloadbalancing", "elb": "elasticloadbalancing",
    "elasticloadbalancingv2": "elasticloadbalancing", "cloudwatch_log": "logs", "sfn": "states",
    "stepfunctions": "states", "opensearch": "es", "opensearchservice": "es", "elasticsearch": "es",
    "cognito": "cognito-idp", "instance": "ec2", "vpc": "ec2", "subnet": "ec2", "security": "ec2",
    "eip": "ec2", "nat": "ec2", "internet": "ec2", "route": "ec2", "launch": "ec2", "ebs": "ec2",
}


def esc(value):
    """Workflow-command data: live tags and ARNs come from the account, not from us."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(value):
    """One Markdown table cell: no row breaks, no pipes, no code-span breakouts."""
    text = re.sub(r"[\r\n]+", " ", str(value or "")).replace("|", "\\|").replace("`", "'")
    return text[:200]


def code(value):
    return f"`{cell(value)}`" if value else ""


def usage_error(msg):
    print(f"::error title={TITLE}::{esc(msg)}")
    return 2


def service_of(typ):
    """ARN service for a register type; None when it cannot be told."""
    if typ.startswith("aws_"):
        parts = typ[4:].split("_")
        word = "_".join(parts[:2]) if "_".join(parts[:2]) in SERVICE_ALIAS else parts[0]
    elif typ.startswith("AWS::"):
        word = typ.split("::")[1].lower()
    else:
        return None
    return SERVICE_ALIAS.get(word, word)


def arn_names(arn):
    """Names an ARN can carry: the resource part, the part after its type, each path segment
    and each path suffix. Covers bucket, function:name, role/path/name, log-group:/a/b,
    repository/ns/name, loadbalancer/app/name/id, parameter/a/b and secret:name-AbCdEf."""
    parts = arn.split(":", 5)
    resource = parts[5] if len(parts) == 6 else arn
    names = {resource}
    m = re.match(r"[^/:]+[/:](.+)", resource)
    if m:
        rest = m.group(1)
        names.add(rest)
        segments = [s for s in re.split(r"[/:]", rest) if s]
        names.update(segments)
        path = rest.split("/")
        names.update("/".join(path[i:]) for i in range(1, len(path)))
        names.add("/" + rest)  # SSM parameter/app/x is declared as /app/x
        names.update(re.sub(r"-[A-Za-z0-9]{6}$", "", n) for n in list(names))  # Secrets Manager name-AbCdEf
    return names


def load_rows(path):
    with open(path) as f:
        data = json.load(f)
    rows = data.get("rows") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError("no rows list")
    out = []
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("arn"), str):
            raise ValueError(f"row without an arn: {json.dumps(r)[:200]}")
        tags = r.get("tags") or {}
        if isinstance(tags, str):
            tags = json.loads(tags) or {}
        if not isinstance(tags, dict):
            raise ValueError(f"{r['arn']}: tags is not an object")
        out.append({"arn": r["arn"], "region": r.get("region"), "account_id": str(r.get("account_id") or ""),
                    "tags": {str(k): "" if v is None else str(v) for k, v in tags.items()}})
    return out


def load_register(path):
    with open(_contained(path)) as f:
        data = json.load(f)
    records = data.get("assets") if isinstance(data, dict) else None
    if not isinstance(records, list) or not all(isinstance(a, dict) and isinstance(a.get("id"), str) for a in records):
        raise ValueError("no assets list of records with an id")
    return records


def unmatchable_reason(a, account):
    if not a.get("identifier"):
        return "no stated identifier (generated at apply time)"
    if not a.get("taggable") or not (a.get("tags") or a.get("tags_unknown")):
        return "never tagged: the tagging API does not list it"
    if account and a.get("account") != account:
        return "no account in its inventory" if not a.get("account") else None
    return ""


def classify(live, records, required, account):
    """Returns the lists drift.json carries."""
    index = {}
    for i, a in enumerate(records):
        if a.get("identifier"):
            index.setdefault((service_of(a.get("type", "")), a["identifier"]), []).append(i)

    untagged, unmanaged, managed, matched = [], [], [], set()
    for r in live:
        missing = [k for k in required if not r["tags"].get(k)]
        if missing:
            untagged.append({"arn": r["arn"], "region": r["region"], "missing": missing})
        service = r["arn"].split(":")[2] if r["arn"].count(":") >= 5 else None
        hits = sorted({i for name in arn_names(r["arn"]) for key in ((service, name), (None, name))
                       for i in index.get(key, [])})
        if hits:
            matched.update(hits)
            managed.append({"arn": r["arn"], "records": [{"repo": records[i].get("repo"), "id": records[i]["id"]}
                                                          for i in hits]})
        else:
            unmanaged.append({"arn": r["arn"], "region": r["region"], "owner": r["tags"].get("owner")})

    orphaned, unmatchable = [], []
    for i, a in enumerate(records):
        if i in matched:
            continue
        reason = unmatchable_reason(a, account)
        if reason is None:
            continue  # another account's record
        entry = {"repo": a.get("repo"), "id": a["id"], "type": a.get("type"), "identifier": a.get("identifier")}
        if reason:
            unmatchable.append(dict(entry, reason=reason))
        else:
            orphaned.append(entry)
    return {"untagged": untagged, "unmanaged": unmanaged, "orphaned": orphaned,
            "unmatchable": unmatchable, "managed": managed}


def annotate(kind, items, fmt):
    for item in items[:MAX_ANNOTATIONS]:
        print(f"::warning title={TITLE}::{esc(fmt(item))}")
    if len(items) > MAX_ANNOTATIONS:
        print(f"::warning title={TITLE}::{len(items) - MAX_ANNOTATIONS} more {kind}: see the report and drift.json")


def section(title, header, rows):
    if not rows:
        return []
    shown = rows[:MAX_ROWS]
    out = [f"### {title}", "", "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in shown]
    if len(rows) > MAX_ROWS:
        out.append(f"\n{len(rows) - MAX_ROWS} more in drift.json.")
    return out + [""]


def render(result, live_count, account):
    acct = f"account {account}" if account else "all accounts"
    c = {k: len(v) for k, v in result.items()}
    lines = ["<!-- asset-drift -->",
             f"## Asset drift, {acct}: {live_count} live resources, {c['untagged']} untagged, "
             f"{c['unmanaged']} unmanaged, {c['orphaned']} orphaned", ""]
    lines += section("Untagged (live, missing required tags)", ["ARN", "Region", "Missing"],
                     [(code(u["arn"]), cell(u["region"]), cell(", ".join(u["missing"]))) for u in result["untagged"]])
    lines += section("Unmanaged (live, not declared in any repository)", ["ARN", "Region", "Owner tag"],
                     [(code(u["arn"]), cell(u["region"]), code(u["owner"])) for u in result["unmanaged"]])
    lines += section("Orphaned (declared, absent from the account)", ["Repo", "Resource", "Identifier"],
                     [(cell(o["repo"]), code(o["id"]), code(o["identifier"])) for o in result["orphaned"]])
    lines.append(f"{c['managed']} live resources matched a register record. {c['unmatchable']} register records "
                 "cannot be checked (no identifier, never tagged, or no account): see drift.json. The tagging API "
                 "lists only resources that carry or once carried a tag, so never-tagged resources are not counted.")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", required=True)
    ap.add_argument("--register", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--account", default="")
    ap.add_argument("--required-tags", default="")
    args = ap.parse_args()
    for p in (args.live, args.register):
        if not Path(p).is_file():
            return usage_error(f"{p} does not exist")
    required = [t.strip() for t in (args.required_tags or DEFAULT_REQUIRED).split(",") if t.strip()]
    try:
        live = load_rows(args.live)
        records = load_register(args.register)
    except (OSError, ValueError) as e:
        return usage_error(f"unusable input: {e}")
    if args.account:
        live = [r for r in live if r["account_id"] == args.account]
    if not live:
        # An empty result is a failed query (role, regions, plugin), not an empty account:
        # comparing it would report every record as orphaned.
        return usage_error("the live query returned no rows for this account: check the role, the regions and the plugin")
    live.sort(key=lambda r: r["arn"])
    records.sort(key=lambda a: (str(a.get("repo", "")), a["id"]))

    if records and not any(a.get("identifier") for a in records):
        print(f"::warning title={TITLE}::no register record has an identifier: every live resource is unmanaged "
              "until the repositories re-run the asset-inventory composite")
    result = classify(live, records, required, args.account)
    annotate("untagged", result["untagged"], lambda u: f"untagged {u['arn']} missing {', '.join(u['missing'])}")
    annotate("unmanaged", result["unmanaged"], lambda u: f"unmanaged {u['arn']} matches no register record")
    annotate("orphaned", result["orphaned"], lambda o: f"orphaned {o['repo']} {o['id']} ({o['identifier']}) not found")

    counts = dict({k: len(v) for k, v in result.items()}, live=len(live))
    with open(args.output, "w") as f:
        json.dump(dict({"account": args.account or None, "required_tags": required, "counts": counts}, **result), f, indent=1)
        f.write("\n")
    report = render(result, len(live), args.account)
    with open(args.report, "w") as f:
        f.write(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"untagged-count={counts['untagged']}\nunmanaged-count={counts['unmanaged']}\n"
                    f"orphaned-count={counts['orphaned']}\nreport-path={args.report}\n")
    print(f"{TITLE}: {len(live)} live, {counts['untagged']} untagged, {counts['unmanaged']} unmanaged, "
          f"{counts['orphaned']} orphaned, {counts['unmatchable']} unmatchable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
