"""Gate a ZAP baseline JSON report (issue #65).

Usage: gate.py --report zap.json --fail-on-severity critical|high|medium|low|none [--rules rules.tsv]
       gate.py --rules rules.tsv   (check the rules file only, before the scan)

Annotates each alert and fails when one is at or above fail-on-severity
(docs/gate-policy.md: ZAP High is high, Medium medium, Low low; critical
blocks on High like high). The rules file is ZAP's own baseline config,
parsed as zap-baseline.py parses it (docker/zap_common.py load_config): at
least three tab-separated fields per line, `<plugin id>\\t<level>\\t<text>`.
- IGNORE drops the alert;
- PASS, INFO and WARN report it without blocking;
- FAIL blocks whatever its risk;
- OUTOFSCOPE drops the alert's URLs that match the regex in the third field,
  for a comma-separated list of plugin ids or `*`; an alert with no URL left
  is dropped. ZAP applies these to its own summary but not to the JSON report.
With --target, only URLs at the target's origin count, as in ZAP's own
summary (zap-api-scan.py resets the target to its host, then zap_get_alerts
with baseurl=target), but compared on a path boundary
with scheme and host case and default ports normalised; alerts of a site at
another origin are dropped too, site-level ones included. zap-api-scan.py writes
the whole session to the JSON report, including hosts such as a remote
definition's. A report with no site at the target's origin fails: nothing
there was scanned (a SOAP definition, for one, is scanned at the host its
WSDL names, not at target-url).
Prints high-count, medium-count, low-count, info-count and blocking-count
for GITHUB_OUTPUT; exits 1 when something blocks.
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

RISK = {3: "High", 2: "Medium", 1: "Low", 0: "Informational"}
THRESHOLD = {"critical": 3, "high": 3, "medium": 2, "low": 1, "none": 99}
LEVELS = {"PASS", "IGNORE", "INFO", "WARN", "FAIL"}


def esc(text, prop=False):
    """Escape workflow-command text (and, for properties, ':' and ',')."""
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def cell(text):
    """One Markdown table cell: no line breaks, no column separators."""
    return " ".join(str(text).split()).replace("|", "\\|")


def load_rules(path):
    rules, scope = {}, {}
    if not path:
        return rules, scope
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        if line.startswith("#") or not line.strip():
            continue
        where = f"file={esc(path, True)},line={n},title=zap-baseline"
        if line.count("\t") < 2:
            sys.exit(f"::error {where}::each rule needs three tab-separated fields (<plugin id>, <level>, <text>); "
                     "ZAP rejects this line")
        key, level, text = line.rstrip().split("\t", 2)
        if level == "OUTOFSCOPE":
            try:
                pattern = re.compile(text)
            except re.error as err:
                sys.exit(f"::error {where}::OUTOFSCOPE regex does not compile: {esc(err)}")
            for plugin in key.split(","):
                scope.setdefault(plugin, []).append(pattern)
        elif level in LEVELS:
            rules[key] = level
        else:
            sys.exit(f"::error {where}::rule level must be PASS, IGNORE, INFO, WARN, FAIL or OUTOFSCOPE, got '{esc(level)}'")
    return rules, scope


def norm(url):
    """Lower-case scheme and host, drop a default port and any userinfo."""
    try:
        p = urllib.parse.urlsplit(url)
        host, port = (p.hostname or ""), p.port
    except ValueError:
        return url
    if ":" in host:
        host = f"[{host}]"
    if port and (p.scheme.lower(), port) not in (("http", 80), ("https", 443)):
        host = f"{host}:{port}"
    return urllib.parse.urlunsplit((p.scheme.lower(), host, p.path, p.query, p.fragment))


def origin(url):
    p = urllib.parse.urlsplit(norm(url))
    return f"{p.scheme}://{p.netloc}"


def under(uri, base):
    """uri is base itself or below it: http://h:8082 does not match http://h:80821/."""
    if not base:
        return True
    uri, base = norm(uri), norm(base).rstrip("/")
    return uri == base or uri.startswith(base) and uri[len(base):len(base) + 1] in ("/", "?", "#")


def in_scope(plugin, uri, scope):
    return not any(p.match(uri) for p in scope.get("*", []) + scope.get(plugin, []))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", help="ZAP JSON report; omit to only check the rules file")
    ap.add_argument("--fail-on-severity", default="high", choices=sorted(THRESHOLD))
    ap.add_argument("--rules", default="")
    ap.add_argument("--target", default="", help="count only URLs at this URL's origin (scheme, host, port)")
    ap.add_argument("--title", default="ZAP baseline", help="annotation and summary title (zap-api passes 'ZAP API scan')")
    args = ap.parse_args()

    rules, scope = load_rules(args.rules)
    if not args.report:
        return 0
    threshold = THRESHOLD[args.fail_on_severity]
    try:
        sites = json.loads(Path(args.report).read_text()).get("site", [])
    except (OSError, ValueError, AttributeError) as err:
        sys.exit(f"::error title=zap-baseline::cannot read the ZAP report {esc(args.report)}: {esc(err)}")
    if args.target and not any(origin(s.get("@name", "")) == origin(args.target) for s in sites):
        seen = ", ".join(s.get("@name", "") for s in sites) or "none"
        sys.exit(f"::error title={esc(args.title, True)}::the report has no site at {esc(origin(args.target))} "
                 f"(sites: {esc(seen)}), so nothing at the target was scanned")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0, "blocking": 0}
    rows = []
    for site in sites:
        # A site-level alert (no instances) is only as in scope as its site.
        if args.target and origin(site.get("@name", "")) != origin(args.target):
            continue
        for alert in site.get("alerts", []):
            plugin = str(alert.get("pluginid", ""))
            rule = rules.get(plugin)
            if rule == "IGNORE":
                continue
            instances = alert.get("instances", [])
            uris = [i.get("uri", "") for i in instances if in_scope(plugin, i.get("uri", ""), scope)
                    and under(i.get("uri", ""), args.target and origin(args.target))]
            if instances and not uris:
                continue
            risk = int(alert.get("riskcode", 0))
            counts[{3: "high", 2: "medium", 1: "low"}.get(risk, "info")] += 1
            blocks = rule == "FAIL" or (rule not in {"PASS", "INFO", "WARN"} and risk >= threshold)
            counts["blocking"] += blocks
            name = alert.get("name") or alert.get("alert", plugin)
            msg = (f"{name} ({RISK.get(risk, risk)}, plugin {plugin}) on {len(uris)} URL(s), "
                   f"e.g. {uris[0] if uris else site.get('@name', '')}")
            if blocks:
                print(f"::error title={esc(args.title, True)}::{esc(msg)}", file=sys.stderr)
            elif risk >= 1:
                print(f"::warning title={esc(args.title, True)}::{esc(msg)}", file=sys.stderr)
            status = "blocks" if blocks else (rule or "reported")
            rows.append((-risk, f"| {RISK.get(risk, risk)} | {cell(name)} | {cell(plugin)} | {len(uris)} | {status} |"))

    totals = (f"High {counts['high']}, Medium {counts['medium']}, Low {counts['low']}, "
              f"Informational {counts['info']}; {counts['blocking']} blocking.")
    summary = [f"### {cell(args.title)} (fail-on-severity: {args.fail_on_severity})", "", totals, ""]
    if rows:
        summary += ["| Risk | Alert | Plugin | URLs | Status |", "|---|---|---|---|---|",
                    *(line for _, line in sorted(rows))]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(summary) + "\n")
    for key, value in counts.items():
        print(f"{key}-count={value}")
    return 1 if counts["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
