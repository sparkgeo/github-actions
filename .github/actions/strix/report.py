"""Turn a Strix run directory into the files this repository keeps (issue #188).

Usage: report.py --run-dir DIR --out-dir DIR --target URL --fail-on-severity LEVEL

Copies only the report files out of the run directory: never run.json,
strix.log or .state/, which hold the instruction (with the test account),
the full model history and the settings. Values in the STRIX_REDACT
environment variable (one per line) are replaced in every copied file, as
written and in their JSON-escaped, URL-encoded and HTML-escaped forms.
Then reads vulnerabilities.json and writes, in --out-dir:

  findings.json  one entry per finding: key, severity, confirmed, title, ...
  strix.sarif    SARIF 2.1.0 for code scanning
  summary.md     the job summary

A finding is *confirmed* when the agent rated it confidence "high", wrote a
proof of concept, and cited HTTP exchanges that Strix checked against its
proxy history. Strix never runs the proof of concept itself, and tells the
agent that a finding it could not execute is at best "medium", so this is the
closest Strix 1.8 comes to "the exploit worked". Every other finding is
ai-informational (docs/ai-security-agent-rule.md, rule 6): it starts no SLA
clock and never counts toward the gate.

Prints total=, confirmed=, informational=, blocking= and status= lines for
GITHUB_OUTPUT. blocking counts confirmed findings at or above
--fail-on-severity (critical, high, medium, low or none). Exits 2 when the
run directory or vulnerabilities.json cannot be read.
"""

import argparse
import hashlib
import html
import json
import os
import shutil
import sys
import urllib.parse
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
FAIL_ON = {"none": None, "low": 1, "medium": 2, "high": 3, "critical": 4}
# The files a reader needs. vulnerabilities/*.md and vulnerabilities.json hold
# working exploit code: the artefact is for private repositories.
KEEP = ["vulnerabilities.json", "vulnerabilities.csv", "penetration_test_report.md", "vulnerabilities"]
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def fail(msg):
    print(f"::error title=strix::{msg}", file=sys.stderr)
    sys.exit(2)


def text(value, limit=200):
    return " ".join(str(value or "").split())[:limit]


def rank(severity):
    # Strix derives severity from the CVSS vector; anything else counts as critical, so it cannot slip under the gate.
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES) - 1


def copy_reports(run_dir, out_dir, secrets):
    # Symlinks are never followed: one could point at a file on the runner and copy it into the artefact.
    for name in KEEP:
        src = run_dir / name
        if src.is_symlink():
            continue
        if src.is_dir():
            shutil.copytree(src, out_dir / name, symlinks=True, dirs_exist_ok=True)
            for link in [p for p in (out_dir / name).rglob("*") if p.is_symlink()]:
                link.unlink()
        elif src.is_file():
            shutil.copy2(src, out_dir / name)
    if not secrets:
        return
    forms = set()
    for secret in secrets:
        forms |= {secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1],
                  urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret), html.escape(secret)}
    # Longest first, so a form that contains another is replaced whole.
    forms = sorted(forms, key=len, reverse=True)
    for path in out_dir.rglob("*"):
        if path.is_file() and not path.is_symlink():
            data = path.read_text(encoding="utf-8", errors="replace")
            for form in forms:
                data = data.replace(form, "[redacted]")
            path.write_text(data, encoding="utf-8")


def confirmed(v):
    return (str(v.get("confidence", "")).lower() == "high"
            and bool(str(v.get("poc_script_code") or "").strip())
            and bool(v.get("http_exchange_ids")))


def finding(v):
    severity = str(v.get("severity") or "").lower()
    method, endpoint, title = text(v.get("method"), 10), text(v.get("endpoint"), 500), text(v.get("title"))
    locations = v.get("code_locations") or []
    file = text(locations[0].get("file"), 300) if locations and isinstance(locations[0], dict) else ""
    cwe = text(v.get("cwe"), 20)
    # The key is what makes a finding "the same" across runs. The model words the title afresh each run, so it
    # is used only when the finding has neither an endpoint nor a file.
    basis = f"{cwe.upper()}|{method.upper()}|{endpoint}|{file}" if endpoint or file else title.lower()
    key = hashlib.sha256(basis.encode()).hexdigest()[:16]
    return {
        "key": f"strix:{key}",
        "id": text(v.get("id"), 20),
        "severity": severity if severity in SEVERITIES else "unknown",
        "confirmed": confirmed(v),
        "confidence": text(v.get("confidence"), 10),
        "title": title,
        "cvss": v.get("cvss") if isinstance(v.get("cvss"), (int, float)) else None,
        "cwe": cwe,
        "method": method,
        "endpoint": endpoint,
        "file": file,
        "line": locations[0].get("start_line") if locations and isinstance(locations[0], dict) else None,
    }


def sarif(findings, target):
    rules, results = {}, []
    for f in findings:
        rule_id = "strix/" + (f["cwe"].upper() if f["cwe"] else f["key"].split(":")[1])
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": f["title"] or rule_id},
                                   "properties": {"tags": ["security", "dast"]}})
        # A URL finding has no file: it is located at the URL it was found on.
        uri = f["file"] or urllib.parse.urljoin(target, f["endpoint"])
        region = {"startLine": f["line"]} if isinstance(f["line"], int) and f["line"] > 0 else {"startLine": 1}
        props = {"tags": ["security"] + ([] if f["confirmed"] else ["ai-informational"]), "confidence": f["confidence"]}
        if f["confirmed"] and f["cvss"] is not None:
            props["security-severity"] = str(f["cvss"])
        where = f" ({f['method']} {f['endpoint']})" if f["endpoint"] else ""
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL.get(f["severity"], "error") if f["confirmed"] else "note",
            "message": {"text": f"{f['title']}{where}. Strix severity {f['severity']}, confidence {f['confidence'] or 'unknown'}; "
                                + ("confirmed." if f["confirmed"] else "not confirmed (ai-informational).")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}],
            "partialFingerprints": {"strixFinding/v1": f["key"]},
            "properties": props,
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Strix", "informationUri": "https://github.com/usestrix/strix",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }


def summary(findings, target, status, blocking, fail_on):
    def cell(value):
        # Model text goes into code spans, so the summary renders no links, images or HTML from it.
        return "`" + str(value).replace("`", " ").replace("|", " ") + "`" if value else ""

    confirmed_count = sum(f["confirmed"] for f in findings)
    lines = [
        "## Strix",
        "",
        f"Target {cell(target)}, run status {cell(status)}: {len(findings)} findings, {confirmed_count} confirmed, "
        f"{len(findings) - confirmed_count} ai-informational; {blocking} confirmed at or above {fail_on}.",
        "",
    ]
    if findings:
        lines += ["| Severity | Confirmed | Finding | Where | Report |", "|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda f: (not f["confirmed"], -rank(f["severity"]))):
            where = f"{f['method']} {f['endpoint']}".strip() or f["file"]
            lines.append(f"| {f['severity']} | {'yes' if f['confirmed'] else 'no'} | {cell(f['title'])} | {cell(where)} | {cell(f['id'])} |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--target", required=True)
    ap.add_argument("--fail-on-severity", required=True, choices=list(FAIL_ON))
    args = ap.parse_args()
    if not args.run_dir.is_dir():
        fail(f"no Strix run directory at {args.run_dir}")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    secrets = [s for s in os.environ.get("STRIX_REDACT", "").splitlines() if s.strip()]
    copy_reports(args.run_dir, args.out_dir, secrets)

    # Only the status field of run.json is read; the file itself holds the instruction.
    try:
        status = text(json.loads((args.run_dir / "run.json").read_text(encoding="utf-8")).get("status"), 20) or "unknown"
    except (OSError, ValueError, AttributeError):
        status = "unknown"
    vulns_path = args.out_dir / "vulnerabilities.json"
    # Strix writes vulnerabilities.json only once a finding is filed.
    try:
        vulns = json.loads(vulns_path.read_text(encoding="utf-8")) if vulns_path.exists() else []
    except (OSError, ValueError) as err:
        fail(f"cannot read {vulns_path}: {err}")
    if not isinstance(vulns, list) or not all(isinstance(v, dict) for v in vulns):
        fail(f"{vulns_path} is not a list of finding objects")

    findings = [finding(v) for v in vulns]
    threshold = FAIL_ON[args.fail_on_severity]
    blocking = 0 if threshold is None else sum(f["confirmed"] and rank(f["severity"]) >= threshold for f in findings)
    (args.out_dir / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (args.out_dir / "strix.sarif").write_text(json.dumps(sarif(findings, args.target), indent=2), encoding="utf-8")
    (args.out_dir / "summary.md").write_text(summary(findings, args.target, status, blocking, args.fail_on_severity), encoding="utf-8")
    confirmed_count = sum(f["confirmed"] for f in findings)
    print(f"total={len(findings)}\nconfirmed={confirmed_count}\ninformational={len(findings) - confirmed_count}\n"
          f"blocking={blocking}\nstatus={status}")


if __name__ == "__main__":
    main()
