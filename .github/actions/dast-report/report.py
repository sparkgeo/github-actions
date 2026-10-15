"""Combine scheduled DAST results and gate them (issue #68).

Usage: report.py --out findings.json --fail-on-severity critical|high|medium|low|none
                 --target URL [--rules rules.tsv] [--zap zap.json ...] [--nuclei nuclei.json]

Reads the ZAP JSON reports (full scan and API scan) and the nuclei JSON
export and puts them on the docs/gate-policy.md scale: ZAP High is high
(critical blocks on it too, as in the zap-baseline gate), nuclei keeps its
own severity, and info never blocks. ZAP alerts go through the zap-baseline
gate's rules file and target filter, so they count as the scan jobs' own
gates would. Every High and Critical finding is written to --out for the
tracking issue. Every file named must exist and parse: a missing one means
its scan failed, and the run fails rather than report fewer findings.
Prints high-count, critical-count and blocking-count for GITHUB_OUTPUT.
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


def load(path, kind):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as err:
        sys.exit(f"::error title=dast-scheduled::cannot read the {kind} results {gate.esc(path)} "
                 f"(did the scan job fail?): {gate.esc(err)}")


def zap_findings(path, rules, scope, target):
    doc = load(path, "ZAP")
    sites = doc.get("site", []) if isinstance(doc, dict) else []
    if not any(gate.origin(s.get("@name", "")) == gate.origin(target) for s in sites):
        sys.exit(f"::error title=dast-scheduled::{gate.esc(path)} has no site at {gate.esc(gate.origin(target))}, "
                 "so nothing at the target was scanned")
    for site in sites:
        for alert in site.get("alerts", []):
            plugin = str(alert.get("pluginid", ""))
            rule = rules.get(plugin)
            if rule == "IGNORE":
                continue
            uris = [i.get("uri", "") for i in alert.get("instances", [])
                    if gate.in_scope(plugin, i.get("uri", ""), scope) and gate.under(i.get("uri", ""), gate.origin(target))]
            if alert.get("instances") and not uris:
                continue
            where = uris[0] if uris else site.get("@name", "")
            yield {"tool": "zap", "id": plugin, "rule": rule,
                   "severity": ZAP_RISK.get(int(alert.get("riskcode", 0)), "info"),
                   "name": alert.get("name") or alert.get("alert", plugin), "where": where,
                   "key": f"zap:{plugin}:{urlsplit(where).path}"}


def nuclei_findings(path):
    doc = load(path, "nuclei")
    if not isinstance(doc, list):
        sys.exit(f"::error title=dast-scheduled::{gate.esc(path)} is not a nuclei JSON export (a list)")
    for f in doc:
        info = f.get("info") or {}
        where = f.get("matched-at") or f.get("host", "")
        yield {"tool": "nuclei", "id": f.get("template-id", ""), "rule": None,
               "severity": str(info.get("severity", "info")).lower(),
               "name": info.get("name", ""), "where": where,
               "key": f"nuclei:{f.get('template-id')}:{urlsplit(where).path}"}


def blocks(f, threshold):
    if f["rule"] == "FAIL":
        return True
    if f["rule"] in {"PASS", "INFO", "WARN"}:
        return False
    rank = RANK.get(f["severity"], 0)
    if f["tool"] == "zap" and threshold == THRESHOLD["critical"]:
        threshold = RANK["high"]  # ZAP has no critical: critical blocks on High, as in the zap-baseline gate
    return rank >= max(threshold, 1)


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
        findings += nuclei_findings(args.nuclei)

    threshold = THRESHOLD[args.fail_on_severity]
    serious = sorted((f for f in findings if RANK.get(f["severity"], 0) >= RANK["high"]),
                     key=lambda f: (-RANK[f["severity"]], f["key"]))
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
    sys.exit(main())
