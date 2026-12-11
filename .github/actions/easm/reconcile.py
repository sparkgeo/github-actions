#!/usr/bin/env python3
"""External attack-surface scan: scope check, targets and reconciliation (issue #184).

Usage:
  reconcile.py check-scope --scope FILE --allowed-domains "a.example b.example"
  reconcile.py targets --scope FILE --out FILE [--register assets.json]
                       [--hosts FILE ...]
  reconcile.py pin --scope FILE --dnsx FILE --out FILE --hosts-file FILE
  reconcile.py reconcile --scope FILE --out-dir DIR [--register assets.json]
                         [--dnsx FILE] [--httpx FILE] [--naabu FILE]
                         [--nuclei FILE] [--dnstwist FILE] [--status FILE]
                         [--now ISO8601] [--unknown-threshold 3]

check-scope: the file exists, lists at least one domain, and every domain and
CIDR has an owner and an authorisation ('owned', or a reference for
client-run infrastructure); known hosts sit inside a scoped domain; exclude
entries are lower-case hostnames; every domain is equal to or under one of
--allowed-domains, which comes from a protected source (an organisation or
repository variable), not from the scope file a branch can edit. An empty
allowlist fails. Exit 1 otherwise.

targets: the hosts the scan may probe. Scoped domains, known hosts, the
register's expected-public hosts and any --hosts files (certificate
transparency, subfinder), kept only when equal to or under a scoped domain and
not excluded. Nothing outside the scope file reaches a scanner.

pin: resolve once. From the dnsx answers, the in-scope hosts whose every A
and AAAA address is public (no loopback, private, link-local, shared,
multicast or reserved address), and an /etc/hosts block mapping each to
those addresses, so later tools connect where the check looked even if the
record changes mid-scan (DNS rebinding).

reconcile: joins the discovery outputs (dnsx, httpx, naabu JSON lines; nuclei
JSON lines; dnstwist JSON) with what we expect to be public: known_hosts from
the scope file plus the register's DNS records and `exposure=public`
resources. Writes findings.json, unknown-assets.md, retired-candidates.md,
public-assets.md (the quarterly attestation list) and summary.md. Finding
kinds: unknown-asset (High), takeover-candidate (High), nuclei finding (its own
severity), lookalike-domain (Medium), retired-candidate (informational). With
--status (tool -> {"rc", "lines"}), a tool that failed or timed out, or a run
where no target answered, marks the run degraded.

Standard library only; run with python3 -I.
"""

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

DNS_TYPES = {"aws_route53_record", "AWS::Route53::RecordSet", "google_dns_record_set",
             "azurerm_dns_a_record", "azurerm_dns_aaaa_record", "azurerm_dns_cname_record",
             "cloudflare_record"}
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def norm(host):
    return (host or "").strip().lower().rstrip(".")


def read_jsonl(path):
    if not path or not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                print(f"::warning title=easm::skipping unparseable line in {path}")
    return out


def read_json(path, default):
    if not path or not os.path.exists(path):
        return default
    with open(path) as f:
        return json.load(f)


def in_scope(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def scoped_domains(scope):
    return [norm(d["domain"]) for d in scope.get("domains", []) if d.get("domain")]


def check_scope(path, allowed):
    if not os.path.exists(path):
        print(f"::error title=easm scope::{path} does not exist")
        return 1
    scope = read_json(path, {})
    errors = []
    if not scope.get("domains"):
        errors.append("no domains: list at least one domain the scan is authorised to probe")
    for d in scope.get("domains", []):
        if not HOST_RE.match(norm(d.get("domain", ""))):
            errors.append(f"domain {d.get('domain')!r} is not a hostname")
        if not d.get("owner"):
            errors.append(f"domain {d.get('domain')} has no owner")
        if not d.get("authorisation"):
            errors.append(f"domain {d.get('domain')} has no authorisation ('owned' or a reference to the client's written authorisation)")
    for c in scope.get("cidrs", []):
        if not c.get("owner") or not c.get("authorisation"):
            errors.append(f"cidr {c.get('cidr')} needs owner and authorisation")
    domains = scoped_domains(scope)
    allow = [norm(d) for d in re.split(r"[\s,]+", allowed or "") if d]
    if not allow:
        errors.append("allowed-domains is empty: pass the domains this repository may scan from a protected source "
                      "(an organisation or repository variable), not from the scope file")
    for a in allow:
        if not HOST_RE.match(a):
            errors.append(f"allowed domain {a!r} is not a hostname")
    for d in domains:
        if allow and not in_scope(d, allow):
            errors.append(f"domain {d} is not under allowed-domains; the scope file cannot authorise a domain on its own")
    for h in scope.get("known_hosts", []):
        if not h.get("owner"):
            errors.append(f"known host {h.get('host')} has no owner")
        if not in_scope(norm(h.get("host", "")), domains):
            errors.append(f"known host {h.get('host')} is outside every scoped domain")
    for e in scope.get("exclude", []):
        if not isinstance(e, str) or e != norm(e) or not HOST_RE.match(e):
            errors.append(f"exclude entry {e!r} is not a lower-case hostname without a trailing dot")
    for e in errors:
        print(f"::error title=easm scope::{e}")
    return 1 if errors else 0


def register_host(a):
    """The DNS name a register record stands for, or "" when it has none.

    inventory.py puts the IaC label in `name` (`api`, a CloudFormation logical
    id) and the stated identifier (a DNS record's name) in `identifier`."""
    for v in (a.get("identifier"), a.get("name")):
        h = norm(v if isinstance(v, str) else "")
        if HOST_RE.match(h):
            return h
    return ""


def expected_public(scope, register):
    """host -> {"owner", "source"} for everything we expect to answer from the internet."""
    exp = {}
    for h in scope.get("known_hosts", []):
        exp[norm(h["host"])] = {"owner": h.get("owner", ""), "source": "scope.known_hosts"}
    for a in (register or {}).get("assets", []):
        tags = a.get("tags") or {}
        host = register_host(a)
        if not host:
            continue
        where = f'{a.get("repo", "?")} {a.get("id", "?")}'
        if a.get("type") in DNS_TYPES:
            exp.setdefault(host, {"owner": tags.get("owner", ""), "source": where})
        elif tags.get("exposure") == "public":
            exp.setdefault(host, {"owner": tags.get("owner", ""), "source": f"{where} (exposure=public)"})
    return exp


def targets(args):
    scope = read_json(args.scope, {})
    domains = scoped_domains(scope)
    exclude = {norm(h) for h in scope.get("exclude", [])}
    register = read_json(args.register, None) if args.register else None
    candidates = set(domains) | set(expected_public(scope, register))
    for path in args.hosts or []:
        if os.path.exists(path):
            with open(_contained(path)) as f:
                candidates |= {norm(line).removeprefix("*.") for line in f if line.strip()}
    keep = sorted(h for h in candidates if HOST_RE.match(h) and in_scope(h, domains) and h not in exclude)
    dropped = sum(1 for h in candidates if HOST_RE.match(h) and not in_scope(h, domains))
    if dropped:
        print(f"::notice title=easm::{dropped} candidate hosts are outside the scoped domains and are not probed")
    with open(_contained(args.out), "w") as f:
        f.write("".join(h + "\n" for h in keep))
    print(f"targets: {len(keep)}")
    return 0


def public(addr):
    """True for an address string a scan may reach: globally routable, not multicast (IPv4-mapped checked as IPv4)."""
    try:
        a = ipaddress.ip_address(addr) if isinstance(addr, str) else None
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return a is not None and a.is_global and not a.is_multicast


def pin(args):
    scope = read_json(args.scope, {})
    domains = scoped_domains(scope)
    exclude = {norm(h) for h in scope.get("exclude", [])}
    addrs, refused = {}, set()
    for r in read_jsonl(args.dnsx):
        host = norm(r.get("host"))
        if not HOST_RE.match(host) or host in exclude or not in_scope(host, domains):
            continue
        answers = (r.get("a") or []) + (r.get("aaaa") or [])
        if not all(public(a) for a in answers):
            refused.add(host)
            continue
        addrs.setdefault(host, set()).update(str(ipaddress.ip_address(a)) for a in answers)
    keep = sorted(h for h in addrs if addrs[h] and h not in refused)
    if refused:
        # host names stay out of the log
        print(f"::warning title=easm::{len(refused)} hosts resolve to a non-public address and are not probed")
    with open(_contained(args.out), "w") as f:
        f.write("".join(h + "\n" for h in keep))
    with open(_contained(args.hosts_file), "w") as f:
        f.write("".join(f"{a} {h}\n" for h in keep for a in sorted(addrs[h])))
    print(f"pinned: {len(keep)}")
    return 0


def cell(v):
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def url_host(value):
    value = value or ""
    if "://" in value:
        return norm(urlsplit(value).hostname)
    return norm(value.rsplit(":", 1)[0] if value.count(":") == 1 else value)


def reconcile(args):
    scope = read_json(args.scope, {})
    domains = scoped_domains(scope)
    exclude = {norm(h) for h in scope.get("exclude", [])}
    register = read_json(args.register, None) if args.register else None
    expected = expected_public(scope, register)
    status = read_json(args.status, {}) if args.status else {}
    now = datetime.strptime(args.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if args.now \
        else datetime.now(timezone.utc).replace(microsecond=0)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def keep(host):
        return bool(host) and host not in exclude and in_scope(host, domains)

    def entry(host):
        return live.setdefault(host, {"a": [], "aaaa": [], "cname": [], "ports": set(), "http": []})

    live = {}  # host -> details
    for r in read_jsonl(args.dnsx):
        host = norm(r.get("host"))
        if not keep(host):
            continue
        d = entry(host)
        d["a"] += r.get("a") or []
        d["aaaa"] += r.get("aaaa") or []
        d["cname"] += [norm(c) for c in (r.get("cname") or [])]
    for r in read_jsonl(args.httpx):
        # httpx v1.12 sets host to the URL's hostname; input is the line it was given
        host = norm(r.get("host")) or url_host(r.get("url")) or url_host(r.get("input"))
        if not keep(host):
            continue
        d = entry(host)
        if r.get("port"):
            d["ports"].add(int(r["port"]))
        d["http"].append({"url": r.get("url"), "status": r.get("status_code"), "title": r.get("title"),
                          "tech": r.get("tech") or []})
    for r in read_jsonl(args.naabu):
        host = norm(r.get("host") or r.get("ip"))
        if keep(host) and r.get("port"):
            port = r["port"]["Port"] if isinstance(r["port"], dict) else r["port"]
            entry(host)["ports"].add(int(port))

    def answers(d):
        return bool(d["a"] or d["aaaa"] or d["ports"] or d["http"])

    for d in live.values():
        d["a"] = sorted(set(d["a"]))
        d["aaaa"] = sorted(set(d["aaaa"]))
        d["cname"] = sorted(set(d["cname"]))

    findings = []
    public_rows = []
    for host in sorted(live):
        d = live[host]
        if not answers(d):
            if d["cname"]:  # resolves to a name that resolves to nothing: dangling
                findings.append({"kind": "takeover-candidate", "severity": "high", "host": host,
                                 "detail": f'CNAME to {", ".join(d["cname"])} which resolves to nothing', "seen": stamp})
            continue
        known = expected.get(host)
        owner = known["owner"] if known else ""
        public_rows.append((host, owner or "(unknown)", known["source"] if known else "discovered",
                            ",".join(str(p) for p in sorted(d["ports"])) or "-",
                            ",".join(d["a"] + d["aaaa"]) or "-"))
        if not known:
            findings.append({"kind": "unknown-asset", "severity": "high", "host": host,
                             "detail": "answers from the internet and matches no register record or known host",
                             "ports": sorted(d["ports"]), "addresses": d["a"] + d["aaaa"], "seen": stamp})

    # dnsx writes no line for a name that does not resolve, so absent counts as not answering
    retired = [(h, expected[h]["owner"], expected[h]["source"]) for h in sorted(expected)
               if keep(h) and not (h in live and (answers(live[h]) or live[h]["cname"]))]
    for h, owner, source in retired:
        findings.append({"kind": "retired-candidate", "severity": "info", "host": h, "owner": owner,
                         "detail": f"expected public ({source}) but no longer resolves", "seen": stamp})

    seen_nuclei = set()
    for r in read_jsonl(args.nuclei):
        info = r.get("info") or {}
        host = url_host(r.get("matched-at")) or url_host(r.get("host"))
        key = (r.get("template-id"), host)
        if not keep(host) or key in seen_nuclei:
            continue
        seen_nuclei.add(key)
        findings.append({"kind": "nuclei", "severity": (info.get("severity") or "info").lower(), "host": host,
                         "template": r.get("template-id"), "name": info.get("name"),
                         "matched_at": r.get("matched-at"), "seen": stamp})

    for r in read_json(args.dnstwist, []):
        if norm(r.get("domain")) in domains:
            continue
        if r.get("dns_a") or r.get("dns_aaaa") or r.get("dns_mx") or r.get("dns_ns"):
            findings.append({"kind": "lookalike-domain", "severity": "medium", "host": norm(r.get("domain")),
                             "detail": f'{r.get("fuzzer")} of a scoped domain; resolves to {", ".join(r.get("dns_a") or r.get("dns_ns") or [])}',
                             "seen": stamp})

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["kind"], f["host"]))
    unknown = [f for f in findings if f["kind"] == "unknown-asset"]
    counts = {k: sum(1 for f in findings if f["kind"] == k)
              for k in ("unknown-asset", "takeover-candidate", "nuclei", "lookalike-domain", "retired-candidate")}
    inventory_review = len(unknown) > args.unknown_threshold
    live_hosts = len([h for h in live if answers(live[h])])
    failed = sorted(t for t, s in status.items() if s.get("rc", 0) != 0)
    degraded = []
    if failed:
        degraded.append("tools failed or timed out: " + ", ".join(f'{t} (exit {status[t]["rc"]})' for t in failed))
    if status and live_hosts == 0:
        degraded.append("no target answered")

    os.makedirs(args.out_dir, exist_ok=True)
    out = {"generated_at": stamp, "scope_domains": domains, "live_hosts": live_hosts,
           "expected_public": len(expected), "counts": counts, "inventory_review": inventory_review,
           "degraded": degraded, "tools": status, "findings": findings}
    with open(os.path.join(args.out_dir, "findings.json"), "w") as f:
        json.dump(out, f, indent=1)
        f.write("\n")

    def table(headers, rows):
        return "\n".join(["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
                         + ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]) + "\n"

    write(args.out_dir, "unknown-assets.md", "# Unknown internet-facing assets\n\n"
          + (table(["Host", "Ports", "Addresses", "Seen"], [(f["host"], ",".join(map(str, f["ports"])) or "-",
                   ",".join(f["addresses"]) or "-", f["seen"]) for f in unknown]) if unknown else "None.\n"))
    write(args.out_dir, "retired-candidates.md", "# Expected public, no longer answering\n\n"
          + (table(["Host", "Owner", "Register source"], retired) if retired else "None.\n"))
    write(args.out_dir, "public-assets.md", f"# Public asset list, {stamp[:10]}\n\n"
          "Every host that answered from the internet in this run. The security owner attests this list each quarter "
          "(SecOps plan Step 31 Standard). A host with owner `(unknown)` is an open unknown-asset finding.\n\n"
          + (table(["Host", "Owner", "Source", "Open ports", "Addresses"], public_rows) if public_rows else "None.\n"))
    summary = [f"## External attack surface: {live_hosts} live hosts, {len(unknown)} unknown", "",
               f"Expected public: {out['expected_public']}. Findings: " + ", ".join(f"{k} {v}" for k, v in counts.items()) + "."]
    if degraded:
        summary.append("\n**Degraded run:** " + "; ".join(degraded) + ". An empty list here is not a clean result.")
    if status:
        summary.append("\nTools: " + ", ".join(f'{t} exit {s.get("rc")} ({s.get("lines", 0)} lines)' for t, s in sorted(status.items())) + ".")
    if inventory_review:
        summary.append(f"\n**{len(unknown)} unknown assets exceeds the threshold of {args.unknown_threshold}: inventory review.**")
    write(args.out_dir, "summary.md", "\n".join(summary) + "\n")
    # host names stay out of the step summary and the log: they go to the private release and issues only
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as f:
            f.write("\n".join(summary) + "\n")
    print("\n".join(summary))
    return 0


def write(out_dir, name, text):
    with open(_contained(os.path.join(out_dir, name)), "w") as f:
        f.write(text)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check-scope")
    c.add_argument("--scope", required=True)
    c.add_argument("--allowed-domains", default="")
    t = sub.add_parser("targets")
    t.add_argument("--scope", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--register")
    t.add_argument("--hosts", action="append")
    p = sub.add_parser("pin")
    p.add_argument("--scope", required=True)
    p.add_argument("--dnsx", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--hosts-file", required=True)
    r = sub.add_parser("reconcile")
    r.add_argument("--scope", required=True)
    r.add_argument("--out-dir", required=True)
    r.add_argument("--register")
    for name in ("dnsx", "httpx", "naabu", "nuclei", "dnstwist", "status"):
        r.add_argument(f"--{name}")
    r.add_argument("--now")
    r.add_argument("--unknown-threshold", type=int, default=3)
    args = ap.parse_args()
    if args.cmd == "check-scope":
        return check_scope(args.scope, args.allowed_domains)
    if args.cmd == "targets":
        return targets(args)
    if args.cmd == "pin":
        return pin(args)
    return reconcile(args)


if __name__ == "__main__":
    sys.exit(main())
