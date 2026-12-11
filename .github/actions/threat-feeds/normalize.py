#!/usr/bin/env python3
"""Normalise one upstream threat feed into the mirror's common envelope.

Usage: normalize.py --feed <kev|epss|threatfox|feodo|urlhaus|advisories|vulnrichment>
                    --input FILE
                    --output FILE [--previous FILE] [--now ISO8601]

Envelope: {"schema_version", "feed", "fetched_at", "source_url", "count",
           "upstream_count", "dropped_count", "skipped_count", "meta",
           "entries": [...]}
Entry:    {"value", "type" (cve|ip|domain|url|advisory), "confidence" (0-100),
           "first_seen"?, "last_seen"?, "expires_at"?, "meta"?}

schema_version changes only when a field is removed or changes meaning;
new fields are additive within a version.

Expiry (SecOps plan Step 27 IOC lifecycle): ip 30 days, url 60, domain 90,
advisory 90, cve never. The clock runs from last_seen when the feed has it, else
first_seen. Expired entries are dropped and counted; a feed whose entries
have all expired publishes count 0.

Each upstream entry is checked on its own: a value that does not parse as
its type (an IP address, an http(s) URL, a host name, a CVE id), or an
entry with a missing or malformed field, is skipped and counted in
skipped_count instead of failing the feed.

Exit codes: 0 ok; 1 unreadable feed or no usable entries; 2 upstream entry
count (before expiry) fell by more than half against --previous (the
mirror treats this as an upstream outage). Nothing is written on 1 or 2.
vulnrichment is exempt from both the empty check and the drop check: its
size follows the 30-day KEV window, not upstream health.
Standard library only; run with python3 -I.
"""

import argparse
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

SCHEMA_VERSION = 1

EXPIRY_DAYS = {"ip": 30, "url": 60, "domain": 90, "advisory": 90, "cve": None}

# Public endpoints, recorded as source_url (never the Auth-Key).
SOURCE_URLS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "threatfox": "https://threatfox-api.abuse.ch/api/v1/ (get_iocs, days 7)",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    "urlhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/<Auth-Key>/recent.csv",
    "advisories": "https://github.com/cisagov/CSAF (csaf_files/{IT,OT,VA}/white)",
    "vulnrichment": "https://github.com/cisagov/vulnrichment",
}

MAX_DROP_RATIO = 0.5

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")
CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def esc(text):
    """Workflow-command data: % CR LF must be encoded."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def parse_ts(value):
    """Feed timestamps: 'YYYY-MM-DD', 'YYYY-MM-DD HH:MM:SS[ UTC]' or ISO 8601. None if absent or unparseable."""
    if not value:
        return None
    value = str(value).strip()
    if value.endswith(" UTC"):
        value = value[:-4]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def clean(value, typ):
    """The value in canonical form if it is a valid <typ>, else None."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or (typ != "url" and CONTROL_RE.search(value)):
        return None
    if typ == "cve":
        return value.upper() if CVE_RE.fullmatch(value.upper()) else None
    if typ == "ip":
        try:
            return str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return None
    if typ == "domain":
        value = value.lower().rstrip(".")
        return value if HOST_RE.fullmatch(value) else None
    if typ in ("url", "advisory"):
        if CONTROL_RE.search(value):
            return None
        parts = urlsplit(value)
        return value if parts.scheme in ("http", "https") and parts.hostname else None
    return None


def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    if path.endswith(".gz") or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8")


def entry(value, typ, confidence, first_seen=None, last_seen=None, meta=None):
    """One normalised entry, or None when the value is not a valid <typ>."""
    value = clean(value, typ)
    if value is None:
        return None
    e = {"value": value, "type": typ, "confidence": max(0, min(100, int(confidence)))}
    if first_seen:
        e["first_seen"] = iso(first_seen)
    if last_seen:
        e["last_seen"] = iso(last_seen)
    if meta:
        e["meta"] = meta
    return e


def collect(rows, convert):
    """Apply convert to each upstream row; bad rows are skipped, not fatal."""
    out, skipped = [], 0
    for row in rows:
        try:
            e = convert(row)
        except (KeyError, ValueError, TypeError, AttributeError):
            e = None
        if e is None:
            skipped += 1
        else:
            out.append(e)
    return out, skipped


# --- per-feed parsers: return (entries, skipped_count, envelope_meta) -------

def parse_kev(text):
    data = json.loads(text)
    out, skipped = collect(data["vulnerabilities"], lambda v: entry(
        v["cveID"], "cve", 100, first_seen=parse_ts(v.get("dateAdded")),
        meta={
            "vendor": v.get("vendorProject"), "product": v.get("product"),
            "name": v.get("vulnerabilityName"), "due_date": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse"),
            "forensic_triage": v.get("forensicTriage"),
        },
    ))
    return out, skipped, {"catalog_version": data.get("catalogVersion"), "date_released": data.get("dateReleased")}


def parse_epss(text):
    meta = {}
    rows = []
    for line in text.splitlines():
        if line.startswith("#"):
            for kv in line[1:].split(","):
                k, _, v = kv.partition(":")
                meta[k.strip()] = v.strip()
            continue
        rows.append(line)
    out, skipped = collect(csv.DictReader(io.StringIO("\n".join(rows))), lambda r: entry(
        r["cve"], "cve", 100, meta={"epss": float(r["epss"]), "percentile": float(r["percentile"])}))
    return out, skipped, {"model_version": meta.get("model_version"), "score_date": meta.get("score_date")}


def parse_threatfox(text):
    """The Auth-Key API response ({"query_status", "data": [...]}) or the legacy export ({"<id>": [...]})."""
    data = json.loads(text)
    if "query_status" in data:
        if data["query_status"] not in ("ok", "no_result"):
            raise ValueError(f"query_status {data['query_status']}")
        rows, k_value, k_first, k_last = data.get("data") or [], "ioc", "first_seen", "last_seen"
    else:
        rows = [dict(i, id=k) for k, iocs in data.items() for i in iocs]  # the legacy export keys rows by IOC id
        k_value, k_first, k_last = "ioc_value", "first_seen_utc", "last_seen_utc"

    def convert(i):
        typ, value = i["ioc_type"], i[k_value]
        # id lets consumers cite an indicator without repeating a malware URL (#110).
        meta = {"malware": i.get("malware"), "threat_type": i.get("threat_type"), "tags": i.get("tags"),
                "id": None if i.get("id") is None else str(i["id"])}
        if typ == "ip:port":
            host, _, port = value.rpartition(":")
            typ, value = "ip", host
            meta["port"] = int(port)
        elif typ not in ("domain", "url"):
            return None  # hashes: checksum-verified downloads already cover that path
        return entry(value, typ, i.get("confidence_level") or 50,
                     first_seen=parse_ts(i.get(k_first)), last_seen=parse_ts(i.get(k_last)), meta=meta)

    out, skipped = collect(rows, convert)
    return out, skipped, {}


def parse_feodo(text):
    out, skipped = collect(json.loads(text), lambda i: entry(
        i["ip_address"], "ip", 100 if i.get("status") == "online" else 50,
        first_seen=parse_ts(i.get("first_seen")), last_seen=parse_ts(i.get("last_online")),
        meta={"malware": i.get("malware"), "port": i.get("port"), "status": i.get("status"),
              "as_number": i.get("as_number"), "country": i.get("country")},
    ))
    return out, skipped, {}


def parse_urlhaus(text):
    header = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]
    rows = [line for line in text.splitlines() if line and not line.startswith("#")]
    out, skipped = collect(csv.DictReader(io.StringIO("\n".join(rows)), fieldnames=header), lambda r: entry(
        r["url"], "url", 100 if r.get("url_status") == "online" else 50,
        first_seen=parse_ts(r.get("dateadded")), last_seen=parse_ts(r.get("last_online")),
        meta={"threat": r.get("threat"), "tags": r.get("tags"), "status": r.get("url_status"), "id": r.get("id")},
    ))
    return out, skipped, {}


def parse_advisories(text):
    """cisagov/CSAF TLP:WHITE advisories (IT, OT, VA) as assembled by the mirror:
    {"documents": [{"changed": <changes.csv time>, "csaf": <CSAF 2.0 document>}]}.

    One entry per document, keyed by its cisa.gov page (else its CSAF file URL).
    first_seen is when CISA first published the advisory: the "CISA
    Republication" revision of a republished vendor advisory (whose
    initial_release_date is the vendor's, weeks earlier), else
    initial_release_date, else the changes.csv time. A revision of an old
    advisory changes the file, not first_seen, so it is not new. meta.products
    holds the vendor, family and product names (product tree branches and
    full_product_names), for matching."""
    def first_published(tracking, changed):
        reps = [parse_ts(r.get("date")) for r in tracking.get("revision_history") or []
                if "cisa republication" in str(r.get("summary") or "").lower()]
        reps = [t for t in reps if t]
        return min(reps) if reps else parse_ts(tracking.get("initial_release_date")) or parse_ts(changed)

    def names(branches, out):
        for b in branches or []:
            if b.get("category") in ("vendor", "product_family", "product_name") and isinstance(b.get("name"), str):
                out.add(b["name"].strip())
            names(b.get("branches"), out)
        return out

    def convert(item):
        doc = item["csaf"]
        d = doc["document"]
        refs = [r["url"] for r in d.get("references") or [] if r.get("category") == "self" and isinstance(r.get("url"), str)]
        url = next((u for u in refs if u.startswith("https://www.cisa.gov/")), None) or \
            next((u for u in refs if u.startswith("https://raw.githubusercontent.com/cisagov/CSAF/")), None)
        cves = sorted({v["cve"].upper() for v in doc.get("vulnerabilities") or []
                       if isinstance(v.get("cve"), str) and CVE_RE.fullmatch(v["cve"].upper())})
        tree = doc.get("product_tree") or {}
        products = names(tree.get("branches"), set())
        products |= {p["name"].strip() for p in tree.get("full_product_names") or [] if isinstance(p.get("name"), str)}
        products = sorted(products - {""})
        return entry(url, "advisory", 100, first_seen=first_published(d.get("tracking") or {}, item.get("changed")),
                     meta={"id": d["tracking"]["id"], "title": (d.get("title") or "").strip(),
                           "cves": cves, "products": products})

    out, skipped = collect(json.loads(text)["documents"], convert)
    return out, skipped, {}


def parse_vulnrichment(text):
    """{"records": [<CVE JSON 5 record>...]} as assembled by the mirror from cisagov/vulnrichment.

    Keeps the CISA ADP SSVC decision points (exploitation, automatable, technical impact),
    the highest CVSS base score found in any container, and from every container's
    affected[] the package names and the CPE vendor:product pairs (lower case, at most
    50 of each), which kev-trigger matches against SBOM components."""
    def convert(rec):
        cve = rec["cveMetadata"]["cveId"]
        meta = {"exploitation": None, "automatable": None, "technical_impact": None, "cvss": None}
        packages, cpes = set(), set()
        containers = rec.get("containers") or {}
        for c in [containers.get("cna") or {}] + list(containers.get("adp") or []):
            for a in c.get("affected") or []:
                if not isinstance(a, dict):
                    continue
                if isinstance(a.get("packageName"), str) and a["packageName"].strip():
                    packages.add(a["packageName"].strip().lower())
                for cpe in a.get("cpes") or []:
                    # cpe:2.3:<part>:<vendor>:<product>:... or the 2.2 URI cpe:/<part>:<vendor>:<product>:...
                    # Same rule as kev-trigger match.py cpe_pair, which reads the SBOM side.
                    parts = str(cpe).lower().split(":")
                    if len(parts) < 4 or parts[0] != "cpe":
                        continue
                    vendor, product = (parts[2], parts[3]) if parts[1].startswith("/") else (parts[3:5] + [""])[:2]
                    if vendor not in ("", "*", "-") and product not in ("", "*", "-"):
                        cpes.add(f"{vendor}:{product}")
            for m in c.get("metrics") or []:
                other = m.get("other") or {}
                if other.get("type") == "ssvc":
                    for opt in (other.get("content") or {}).get("options") or []:
                        for k, v in opt.items():
                            key = k.lower().replace(" ", "_")
                            if key in meta:
                                meta[key] = str(v).lower()
                for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                    score = (m.get(key) or {}).get("baseScore")
                    if score is not None and (meta["cvss"] is None or float(score) > meta["cvss"]):
                        meta["cvss"] = float(score)
        meta["packages"] = sorted(packages)[:50]
        meta["cpes"] = sorted(cpes)[:50]
        return entry(cve, "cve", 100, meta=meta)

    out, skipped = collect(json.loads(text)["records"], convert)
    return out, skipped, {}


PARSERS = {"kev": parse_kev, "epss": parse_epss, "threatfox": parse_threatfox, "feodo": parse_feodo,
           "urlhaus": parse_urlhaus, "advisories": parse_advisories, "vulnrichment": parse_vulnrichment}


def apply_expiry(entries, now):
    kept, dropped = [], 0
    for e in entries:
        days = EXPIRY_DAYS[e["type"]]
        if days is None:
            kept.append(e)
            continue
        seen = parse_ts(e.get("last_seen")) or parse_ts(e.get("first_seen"))
        if seen is None:
            kept.append(e)  # no date to age from; keep rather than guess
            continue
        expires = seen + timedelta(days=days)
        if expires <= now:
            dropped += 1
            continue
        e["expires_at"] = iso(expires)
        kept.append(e)
    return kept, dropped


def previous_count(path, title):
    """Upstream entry count of the previous snapshot; 0 (check skipped) when unreadable."""
    try:
        with open(path) as f:
            doc = json.load(f)
        if not isinstance(doc, dict):
            raise ValueError(f"not an object but {type(doc).__name__}")
        return int(doc.get("upstream_count", doc.get("count", 0)))
    except (OSError, ValueError, TypeError) as exc:
        print(f"::warning title={title}::previous snapshot unreadable, drop check skipped: {esc(exc)}")
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", required=True, choices=sorted(PARSERS))
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--previous", help="yesterday's normalised file, for the drop check")
    ap.add_argument("--now", help="override fetched_at (ISO 8601 Z), for tests")
    args = ap.parse_args()

    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc).replace(microsecond=0)
    title = f"threat-feeds {args.feed}"
    try:
        entries, skipped, meta = PARSERS[args.feed](read_text(args.input))
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as exc:
        # malformed upstream payload (JSONDecodeError and UnicodeDecodeError are ValueErrors)
        print(f"::error title={title}::cannot parse {esc(args.input)}: {type(exc).__name__}: {esc(exc)}")
        return 1
    # vulnrichment follows the 30-day KEV window, so empty and shrinking are both normal.
    # Windowed feeds hold what changed in the last N days, so their size swings.
    windowed = args.feed in ("vulnrichment", "advisories")
    # Vulnrichment can be empty (no new KEV entries); 30 days of CSAF changes cannot.
    if not entries and args.feed != "vulnrichment":
        print(f"::error title={title}::feed has no usable entries ({skipped} skipped)")
        return 1

    # The drop check measures upstream health, so it counts entries before expiry.
    upstream = len(entries)
    if args.previous and not windowed:
        prev = previous_count(args.previous, title)
        if prev and upstream < prev * MAX_DROP_RATIO:
            print(f"::error title={title}::upstream entry count fell from {prev} to {upstream} (more than {int(MAX_DROP_RATIO * 100)} percent); upstream outage or format change")
            return 2

    entries, dropped = apply_expiry(entries, now)
    env = {
        "schema_version": SCHEMA_VERSION, "feed": args.feed, "fetched_at": iso(now),
        "source_url": SOURCE_URLS[args.feed], "count": len(entries), "upstream_count": upstream,
        "dropped_count": dropped, "skipped_count": skipped, "meta": meta, "entries": entries,
    }
    with open(args.output, "w") as f:
        json.dump(env, f, separators=(",", ":"))
        f.write("\n")

    print(f"{args.feed}: {len(entries)} entries ({dropped} expired, {skipped} skipped)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
