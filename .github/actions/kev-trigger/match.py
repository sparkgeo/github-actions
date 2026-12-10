#!/usr/bin/env python3
"""Match new KEV entries and CISA advisories against the products we run.

Usage: match.py --feeds-dir DIR --products FILE --output FILE
                [--register FILE] [--window-days 7] [--now ISO8601]

Reads kev.json, advisories.json and (optionally) vulnrichment.json from the
threat-feeds snapshot, the caller's product list (format:
docs/examples/kev-trigger-products.json) and, when given, an asset register
(assets[].repo, tags.exposure, tags.owner) for the exposure and owners of each
product's repositories. Writes {"generated_at", "window_days", "matches": [...]},
one match per (signal, product), each with the "issue" (title, labels, body) to
open. SecOps plan Step 27 Standard and Step 40 trigger table: a KEV entry or
advisory naming an inventoried product is a High-tier trigger validated within
72 hours; a KEV entry with total technical impact, or CISA's forensicTriage
flag, on a publicly exposed product also opens forensic triage (Step 25, BOD 26-04).

The output maps exploited CVEs to running products: run this from a private
repo only. Logs and the job summary carry counts only.

Standard library only; run with python3 -I.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

HIGH_HOURS = 72


def parse_ts(value):
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
    return None


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_feed(feeds_dir, name):
    path = os.path.join(feeds_dir, f"{name}.json")
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return json.load(f).get("entries", [])


def load_products(path):
    with open(path) as f:
        products = json.load(f)["products"]
    for p in products:
        aliases = {p["name"]} | set(p.get("match", []))
        # Whole-word match, so "postgresql" does not hit "postgresql-jdbc" and "arc" does not hit "search".
        p["_pattern"] = re.compile(
            r"(?<![\w-])(?:" + "|".join(sorted(re.escape(a.lower()) for a in aliases if a)) + r")(?![\w-])")
        p.setdefault("repos", [])
        p.setdefault("exposure", "internal")
    return products


def register_index(path):
    """repo -> {"exposure": public|internal, "owners": [...]} from register/assets.json."""
    if not path:
        return {}
    with open(path) as f:
        assets = json.load(f).get("assets", [])
    idx = {}
    for a in assets:
        if not a.get("repo"):
            continue
        tags = a.get("tags") or {}
        r = idx.setdefault(a["repo"], {"exposure": "internal", "owners": set()})
        if tags.get("exposure") == "public":
            r["exposure"] = "public"
        if tags.get("owner"):
            r["owners"].add(tags["owner"])
    return {k: {"exposure": v["exposure"], "owners": sorted(v["owners"])} for k, v in idx.items()}


def hits(haystack, products):
    hay = haystack.lower()
    return [p for p in products if p["_pattern"].search(hay)]


def product_context(p, register):
    """Exposure and owners: the register decides exposure when it has a record for any of the
    product's repos (public if any record is public); the product entry is the fallback."""
    known = [register[r] for r in p["repos"] if r in register]
    exposure = ("public" if any(r["exposure"] == "public" for r in known) else "internal") if known else p["exposure"]
    owners = set([p["owner"]] if p.get("owner") else [])
    for r in known:
        owners.update(r["owners"])
    return exposure, sorted(owners)


def issue(m):
    """Title, labels and body of the validation-trigger issue for one match: the sections of
    docs/templates/validation-trigger.yml, filled in. Keep the headings in step with that form."""
    key = m["id"] if m["kind"] == "kev" else (m["cves"][0] if m["cves"] else m["id"])
    labels = ["validation:high", "security-finding", "sla:" + m["sla"]] + (["forensic-triage"] if m["forensic_triage"] else [])
    signal = [f'- {m["title"] or m["id"]}', f'- {m["url"]}']
    if m["kind"] == "kev":
        signal.append(f'- KEV added {(m["kev_added"] or "?")[:10]}, CISA due date {m["kev_due"] or "?"}, '
                      f'known ransomware use: {m["ransomware"] or "unknown"}')
        sv = m["ssvc"]
        if sv:
            cvss = f', CVSS {sv["cvss"]}' if sv.get("cvss") is not None else ""
            signal.append(f'- SSVC (Vulnrichment): exploitation {sv.get("exploitation") or "?"}, automatable '
                          f'{sv.get("automatable") or "?"}, technical impact {sv.get("technical_impact") or "?"}{cvss}')
    else:
        signal.append(f'- CVEs named: {", ".join(m["cves"]) or "none"}')
    signal.append(f'- Product: **{m["product"]}**; exposure: {m["exposure"]}; owners: {", ".join(m["owners"]) or "none recorded"}; '
                  f'repositories: {", ".join(m["repos"]) or "none listed"}')
    body = [
        f'**Signal source**: {"KEV listing" if m["kind"] == "kev" else "CISA advisory"}',
        f"**Tier**: High (validate within {HIGH_HOURS} hours)",
        f'**Validation deadline**: {m["validate_by"]}', "", "### Signal", "", *signal,
    ]
    if m["forensic_triage"]:
        body += ["", "### Forensic triage (BOD 26-04)", "",
                 "Assume the asset was reached before the patch: scope in 0–2 h, preserve evidence in 2–24 h before "
                 "patching, contain in 6–24 h, analysis at 24–48 h, escalation decision with a triage report at 48–72 h."]
    body += ["", "### Techniques to run", "",
             "_Fill in: `atomic:<guid>`, `stratus:<technique>`, a described manual step, or control decomposition "
             "with the layers to test (docs/validation.md)._", "",
             "### Outcome per technique", "", "_`<technique> prevented|detected|logged|missed` with the evidence link._", "",
             "### Closure", "",
             "- [ ] Rules of engagement in `docs/validation.md` (sparkgeo/github-actions) section 1 were followed "
             "(MDR notified, change ticket, non-destructive subset)",
             "- [ ] Every *missed* technique has its own issue with `validation:miss`, `security-finding`, and `sla:high`",
             "- [ ] Evidence is linked above and classified Confidential"]
    return {"title": f'[validation] {key}: {m["product"]}', "labels": labels, "body": "\n".join(body) + "\n"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feeds-dir", required=True)
    ap.add_argument("--products", required=True)
    ap.add_argument("--register")
    ap.add_argument("--window-days", type=int, default=7)
    ap.add_argument("--now")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc).replace(microsecond=0)
    cutoff = now - timedelta(days=args.window_days)
    products = load_products(args.products)
    register = register_index(args.register)
    ssvc = {e["value"]: e.get("meta", {}) for e in load_feed(args.feeds_dir, "vulnrichment")}

    matches, unmatched = [], []
    for e in load_feed(args.feeds_dir, "kev"):
        added = parse_ts(e.get("first_seen"))
        if added is None or added < cutoff:
            continue
        m = e.get("meta", {})
        found = hits(f'{m.get("vendor", "")} {m.get("product", "")} {m.get("name", "")}', products)
        if not found:
            unmatched.append(f'{e["value"]} {m.get("vendor", "")} {m.get("product", "")}'.strip())
        for p in found:
            exposure, owners = product_context(p, register)
            sv = ssvc.get(e["value"], {})
            forensic = exposure == "public" and (
                sv.get("technical_impact") == "total" or str(m.get("forensic_triage", "")).lower() == "yes")
            matches.append({
                "kind": "kev", "id": e["value"], "title": m.get("name"),
                "vendor": m.get("vendor"), "product_name": m.get("product"),
                "kev_added": e.get("first_seen"), "kev_due": m.get("due_date"),
                "ransomware": m.get("ransomware"), "ssvc": sv or None,
                "product": p["name"], "repos": p["repos"], "exposure": exposure, "owners": owners,
                "tier": "high", "validate_by": iso(now + timedelta(hours=HIGH_HOURS)),
                "sla": "critical", "forensic_triage": forensic,
                "url": f'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={e["value"]}',
            })

    for e in load_feed(args.feeds_dir, "advisories"):
        published = parse_ts(e.get("first_seen"))
        if published is None or published < cutoff:
            continue
        m = e.get("meta", {})
        # The title and the CSAF product tree's vendor and product names.
        for p in hits(" ".join([m.get("title") or ""] + list(m.get("products") or [])), products):
            exposure, owners = product_context(p, register)
            matches.append({
                "kind": "advisory", "id": e["value"], "title": m.get("title"), "cves": m.get("cves", []),
                "published": e.get("first_seen"),
                "product": p["name"], "repos": p["repos"], "exposure": exposure, "owners": owners,
                "tier": "high", "validate_by": iso(now + timedelta(hours=HIGH_HOURS)),
                "sla": "high", "forensic_triage": False, "url": e["value"],
            })

    for x in matches:
        x["issue"] = issue(x)

    out = {"generated_at": iso(now), "window_days": args.window_days, "cutoff": iso(cutoff),
           "matches": matches, "unmatched_kev": unmatched}
    with open(args.output, "w") as f:
        json.dump(out, f, indent=1)
        f.write("\n")

    # Counts only: the per-match detail maps exploited CVEs to running products, and run
    # logs are public when the calling repo is (docs/validation.md). It lives in matches.json.
    text = (f"KEV and advisory trigger: window {args.window_days} days to {iso(now)}; {len(matches)} match(es), "
            f"{len(unmatched)} new KEV entries with no product match.\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
