#!/usr/bin/env python3
"""Match new KEV entries and CISA advisories against the products we run.

Usage: match.py --feeds-dir DIR --products FILE --output FILE
                [--register FILE] [--sboms-dir DIR] [--window-days 7] [--now ISO8601]

Reads kev.json, advisories.json and (optionally) vulnrichment.json from the
threat-feeds snapshot, the caller's product list (format:
docs/examples/kev-trigger-products.json) and, when given, an asset register
(assets[].repo, tags.exposure, tags.owner) for the exposure and owners of each
product's repositories. Writes {"generated_at", "window_days", "matches": [...]},
one match per (signal, product), each with the "issue" (title, labels, body) to
open.

With --sboms-dir (DIR/<owner>/<repo>/*.json, CycloneDX or SPDX JSON: each
repository's latest-release SBOMs), a new KEV entry is also matched against
the SBOM components: the CVE's affected package names or CPE vendor:product
from Vulnrichment exactly, or else the KEV product as a whole word in a
component name. A hit adds its repository to the match, so the register gives
exposure and owners. A KEV entry found only in SBOMs gets its own match,
marked as SBOM-only, for the owner to add to the product list when it is real. SecOps plan Step 27 Standard and Step 40 trigger table: a KEV entry or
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
import pathlib
import re
import sys
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone

HIGH_HOURS = 72
MAX_SBOM_HITS = 50
# KEV product names too generic to match a component name.
GENERIC_PRODUCTS = {"", "multiple", "multiple products", "unknown"}


def parse_ts(value):
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
    return None


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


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
    with open(_contained(path)) as f:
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


def purl_keys(purl):
    """Exact-match keys from a purl: name, namespace/name and namespace:name (Maven's group:artifact)."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return set()
    path = purl[4:].split("#")[0].split("?")[0]
    path = path.rsplit("@", 1)[0] if "@" in path.split("/")[-1] else path
    parts = [urllib.parse.unquote(x).lower() for x in path.split("/")[1:] if x]
    if not parts:
        return set()
    keys = {parts[-1]}
    if len(parts) > 1:
        ns = "/".join(parts[:-1])
        keys |= {f"{ns}/{parts[-1]}", f"{ns}:{parts[-1]}"}
    return keys


def cpe_pair(cpe):
    """vendor:product of a CPE 2.3 name (cpe:2.3:a:vendor:product:...) or a CPE 2.2 URI
    (cpe:/a:vendor:product:...); None when either is missing or a wildcard. Same rule as
    threat-feeds normalize.py, so both sides of the match agree."""
    parts = str(cpe or "").lower().split(":")
    if len(parts) < 4 or parts[0] != "cpe":
        return None
    vendor, product = (parts[2], parts[3]) if parts[1].startswith("/") else (parts[3:5] + [""])[:2]
    return f"{vendor}:{product}" if vendor not in ("", "*", "-") and product not in ("", "*", "-") else None


def component(name, version, purls, cpes, group=None):
    name = str(name or "").strip()
    keys = {name.lower()}
    if group:
        keys |= {f"{str(group).lower()}/{name.lower()}", f"{str(group).lower()}:{name.lower()}"}
    for purl in purls:
        keys |= purl_keys(purl)
    return {"name": name, "version": str(version or ""), "keys": keys, "cpes": {c for c in map(cpe_pair, cpes) if c}}


def sbom_components(doc):
    """Components of one CycloneDX or SPDX JSON document."""
    out = []
    if not isinstance(doc, dict):
        return out
    if doc.get("bomFormat") == "CycloneDX":
        stack = list(doc.get("components") or [])
        while stack:
            c = stack.pop()
            if not isinstance(c, dict):
                continue
            stack += list(c.get("components") or [])
            if c.get("name"):
                out.append(component(c["name"], c.get("version"), [c.get("purl")], [c.get("cpe")], c.get("group")))
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        for pkg in doc.get("packages") or []:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            refs = [r for r in pkg.get("externalRefs") or [] if isinstance(r, dict)]
            purls = [r.get("referenceLocator") for r in refs if r.get("referenceType") == "purl"]
            cpes = [r.get("referenceLocator") for r in refs if str(r.get("referenceType", "")).startswith("cpe")]
            out.append(component(pkg["name"], pkg.get("versionInfo"), purls, cpes))
    return out


def load_sboms(directory):
    """{"owner/repo": [component, ...]} from DIR/<owner>/<repo>/*.json. A file that cannot be
    read is skipped with one warning that carries the count only, like the rest of the log."""
    sboms, bad = {}, 0
    for path in sorted(pathlib.Path(_contained(directory)).glob("*/*/*.json")) if directory else []:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            found = sbom_components(json.loads(path.read_text()))
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            bad += 1
            continue
        comps = sboms.setdefault(f"{path.parent.parent.name}/{path.parent.name}", {})
        for c in found:
            # The same component from a repo's CycloneDX and SPDX files: keep the match keys of both.
            seen = comps.setdefault((c["name"].lower(), c["version"]), c)
            if seen is not c:
                seen["keys"] |= c["keys"]
                seen["cpes"] |= c["cpes"]
    if bad:
        print(f"::warning title=kev-trigger::{bad} SBOM file(s) could not be read as CycloneDX or SPDX JSON; skipped")
    return {repo: list(c.values()) for repo, c in sboms.items()}


def sbom_hits(kev_meta, ssvc, sboms):
    """SBOM components a KEV entry names: Vulnrichment's package names or CPEs exactly, else the KEV
    product as a whole word in the component name ("postgresql" never hits "postgresql-jdbc")."""
    product = str(kev_meta.get("product") or "").strip().lower()
    pattern = None if product in GENERIC_PRODUCTS else re.compile(r"(?<![\w-])" + re.escape(product) + r"(?![\w-])")
    packages, cpes = set(ssvc.get("packages") or []), set(ssvc.get("cpes") or [])
    found = []
    for repo in sorted(sboms):
        for c in sboms[repo]:
            via = ("package" if packages & c["keys"] else "cpe" if cpes & c["cpes"]
                   else "name" if pattern and pattern.search(c["name"].lower()) else None)
            if via:
                found.append({"repo": repo, "component": c["name"], "version": c["version"], "via": via})
    return found


def hits(haystack, products):
    hay = haystack.lower()
    return [p for p in products if p["_pattern"].search(hay)]


def sbom_context(exposure, owners, sbom_repos, register, sbom_only):
    """Exposure and owners once the SBOM repos are added. A public register record on any of them
    makes the match public, but they never lower the product entry's exposure. An SBOM-only match
    is internal only when the register knows every repo and none is public; else unknown."""
    known = [register[r] for r in sbom_repos if r in register]
    if any(r["exposure"] == "public" for r in known):
        exposure = "public"
    elif sbom_only:
        exposure = "internal" if sbom_repos and len(known) == len(sbom_repos) else "unknown"
    return exposure, sorted(set(owners).union(*(r["owners"] for r in known)))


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
    if m.get("sbom_hits"):
        def code(text):
            return "`" + " ".join(str(text).replace("`", "'").split())[:100] + "`"
        signal += ["", "SBOM components in each repository's latest release:"]
        if m.get("sbom_only"):
            signal.append(f'_Found only in the SBOMs, not in the product list: if the hit is real, add the product to the '
                          f'product list with the name {code(m["product"])}, so later matches keep this title; if not, close this '
                          f'issue as not affected._')
        signal += [f'- {h["repo"]}: {code(h["component"])}' + (f' {code(h["version"])}' if h["version"] else "") + f' (by {h["via"]})'
                   for h in m["sbom_hits"]]
        if m["sbom_hit_count"] > len(m["sbom_hits"]):
            signal.append(f'- and {m["sbom_hit_count"] - len(m["sbom_hits"])} more (the list stops at {MAX_SBOM_HITS})')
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
    ap.add_argument("--sboms-dir")
    ap.add_argument("--window-days", type=int, default=7)
    ap.add_argument("--now")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc).replace(microsecond=0)
    cutoff = now - timedelta(days=args.window_days)
    products = load_products(args.products)
    register = register_index(args.register)
    ssvc = {e["value"]: e.get("meta", {}) for e in load_feed(args.feeds_dir, "vulnrichment")}
    sboms = load_sboms(args.sboms_dir)

    matches, unmatched = [], []
    for e in load_feed(args.feeds_dir, "kev"):
        added = parse_ts(e.get("first_seen"))
        if added is None or added < cutoff:
            continue
        m = e.get("meta", {})
        sv = ssvc.get(e["value"], {})
        found = hits(f'{m.get("vendor", "")} {m.get("product", "")} {m.get("name", "")}', products)
        in_sboms = sbom_hits(m, sv, sboms)
        sbom_repos = {h["repo"] for h in in_sboms}
        if not found and in_sboms:
            found = [{"name": m.get("product") or e["value"], "repos": [], "exposure": "unknown", "_sbom_only": True}]
        if not found:
            unmatched.append(f'{e["value"]} {m.get("vendor", "")} {m.get("product", "")}'.strip())
        for p in found:
            exposure, owners = sbom_context(*product_context(p, register), sbom_repos, register, p.get("_sbom_only"))
            p = dict(p, repos=sorted(set(p["repos"]) | sbom_repos))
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
                "sbom_hits": in_sboms[:MAX_SBOM_HITS], "sbom_hit_count": len(in_sboms), "sbom_only": bool(p.get("_sbom_only")),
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
    sbom_only = sum(1 for x in matches if x.get("sbom_only"))
    text = (f"KEV and advisory trigger: window {args.window_days} days to {iso(now)}; {len(matches)} match(es) "
            f"({sbom_only} from SBOMs only, {len(sboms)} repositories' SBOMs read), "
            f"{len(unmatched)} new KEV entries with no product match.\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
