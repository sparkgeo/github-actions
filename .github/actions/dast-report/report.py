"""Combine scheduled DAST results and gate them (issue #68).

Usage: report.py --out findings.json --fail-on-severity critical|high|medium|low|none
                 --target URL [--rules rules.tsv] [--zap zap.json ...] [--nuclei nuclei.json]

Reads the ZAP JSON reports (full scan and API scan) and the nuclei JSON
export and puts them on the docs/gate-policy.md scale: ZAP High is high
(critical blocks on it too, as in the zap-baseline gate), nuclei keeps its
own severity, and info never blocks. ZAP alerts go through the zap-baseline
gate's rules file and target filter, so they count as the scan jobs' own
gates would. Every High and Critical finding is written to --out for the
tracking issue, except those the rules file accepts (PASS) or downgrades
(INFO, WARN); a FAIL rule tracks and blocks a finding whatever its severity.
Every file named must exist and parse: a missing one means its scan failed,
and the run fails rather than report fewer findings. An empty nuclei export
means no findings, as in the nuclei gate.
Prints high-count, critical-count and blocking-count for GITHUB_OUTPUT.
Exits 0 (nothing blocks), 1 (findings block) or 2 (a result could not be
read or an input is wrong), so the caller can tell a failed scan from findings.
"""

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

_spec = importlib.util.spec_from_file_location(
    "zap_gate", Path(__file__).resolve().parent.parent / "zap-baseline" / "gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ZAP_RISK = {3: "high", 2: "medium", 1: "low", 0: "info"}
THRESHOLD = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 99}


def fail(msg):
    print(f"::error title=dast-scheduled::{msg}", file=sys.stderr)
    sys.exit(2)


def load(path, kind, empty=None):
    try:
        text = Path(path).read_text()
        return empty if empty is not None and not text.strip() else json.loads(text)
    except (OSError, ValueError) as err:
        fail(f"cannot read the {kind} results {gate.esc(path)} (did the scan job fail?): {gate.esc(err)}")


def key(tool, ident, where):
    # Commas separate keys in the tracking issue's marker, so encode them in the path.
    return f"{tool}:{ident}:{urlsplit(where).path.replace(',', '%2C')}"


def zap_findings(path, rules, scope, target):
    doc = load(path, "ZAP")
    sites = doc.get("site", []) if isinstance(doc, dict) else []
    if not any(gate.origin(s.get("@name", "")) == gate.origin(target) for s in sites):
        fail(f"{gate.esc(path)} has no site at {gate.esc(gate.origin(target))}, so nothing at the target was scanned")
    for site in sites:
        # A site-level alert (no instances) is only as in scope as its site.
        if gate.origin(site.get("@name", "")) != gate.origin(target):
            continue
        for alert in site.get("alerts", []):
            plugin = str(alert.get("pluginid", ""))
            rule = rules.get(plugin)
            if rule == "IGNORE":
                continue
            uris = [i.get("uri", "") for i in alert.get("instances", [])
                    if gate.in_scope(plugin, i.get("uri", ""), scope) and gate.under(i.get("uri", ""), gate.origin(target))]
            if alert.get("instances") and not uris:
                continue
            # One finding per instance, so a new URL for a rule already tracked is a new key.
            for where in sorted(set(uris)) or [site.get("@name", "")]:
                yield {"tool": "zap", "id": plugin, "rule": rule,
                       "severity": ZAP_RISK.get(int(alert.get("riskcode", 0)), "info"),
                       "name": alert.get("name") or alert.get("alert", plugin), "where": where,
                       "key": key("zap", plugin, where)}


def nuclei_findings(path, target):
    doc = load(path, "nuclei", empty=[])
    if not isinstance(doc, list):
        fail(f"{gate.esc(path)} is not a nuclei JSON export (a list)")
    for f in doc:
        info = f.get("info") or {}
        where = f.get("matched-at") or f.get("host", "")
        # Keep findings at the target, as for ZAP: a redirect can take a template to another host.
        if urlsplit(where).scheme in ("http", "https") and not gate.under(where, target and gate.origin(target)):
            continue
        yield {"tool": "nuclei", "id": f.get("template-id", ""), "rule": None,
               "severity": str(info.get("severity", "info")).lower(),
               "name": info.get("name", ""), "where": where,
               "key": key("nuclei", f.get("template-id"), where)}


def blocks(f, threshold):
    if f["rule"] == "FAIL":
        return True
    if f["rule"] in {"PASS", "INFO", "WARN"}:
        return False
    rank = RANK.get(f["severity"], 0)
    if f["tool"] == "zap" and threshold == THRESHOLD["critical"]:
        threshold = RANK["high"]  # ZAP has no critical: critical blocks on High, as in the zap-baseline gate
    return rank >= max(threshold, 1)


def tracked(f):
    if f["rule"] == "FAIL":
        return True
    return RANK.get(f["severity"], 0) >= RANK["high"] and f["rule"] not in {"PASS", "INFO", "WARN"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--fail-on-severity", default="high", choices=sorted(THRESHOLD))
    ap.add_argument("--target", required=True)
    ap.add_argument("--rules", default="")
    ap.add_argument("--zap", action="append", default=[])
    ap.add_argument("--nuclei", default="")
    args = ap.parse_args()

    rules, scope = gate.load_rules(args.rules)
    findings = [f for path in args.zap for f in zap_findings(path, rules, scope, args.target)]
    if args.nuclei:
        findings += nuclei_findings(args.nuclei, args.target)
    # The full scan and the API scan can report the same alert at the same URL: count it once.
    findings = list({f["key"]: f for f in reversed(findings)}.values())[::-1]

    threshold = THRESHOLD[args.fail_on_severity]
    serious = sorted((f for f in findings if tracked(f)),
                     key=lambda f: (-RANK.get(f["severity"], 0), f["key"]))
    blocking = [f for f in findings if blocks(f, threshold)]
    Path(args.out).write_text(json.dumps(serious, indent=2))
    for f in blocking:
        print(f"::error title=DAST scheduled ({f['tool']})::{gate.esc(f['severity'] + ': ' + f['name'] + ' at ' + f['where'])}",
              file=sys.stderr)

    counts = {s: sum(f["severity"] == s for f in findings) for s in ("critical", "high", "medium", "low")}
    lines = [f"### Scheduled DAST (fail-on-severity: {args.fail_on_severity})", "",
             ", ".join(f"{k} {v}" for k, v in counts.items()) + f"; {len(blocking)} blocking.", ""]
    if serious:
        lines += ["| Severity | Tool | Finding | Where |", "|---|---|---|---|",
                  *(f"| {f['severity']} | {f['tool']} | {gate.cell(f['name'])} | {gate.cell(f['where'])} |" for f in serious)]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(lines) + "\n")
    print(f"high-count={counts['high']}")
    print(f"critical-count={counts['critical']}")
    print(f"blocking-count={len(blocking)}")
    return 1 if blocking else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:  # a malformed report must not read as "findings block" (exit 1)
        fail(f"cannot process the results: {gate.esc(repr(err))}")
