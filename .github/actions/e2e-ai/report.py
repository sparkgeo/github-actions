"""Summarise an e2e-ai run (e2e-ai-playwright.yml, issue #182).

report.py tests --report FILE --results DIR --out DIR
    FILE is Playwright's JSON report from a run with --retries 1. A test that
    passed on its retry is a flaky AI step (warning); one that failed twice
    should become a deterministic step (error). DIR/tenant-isolation.jsonl
    holds one line per object user 2 tried to open:
    {"url": ..., "status": <HTTP status>, "shown": <the model's answer>}.
    A 2xx status that the model also read as showing user 1's object is a
    cross-tenant read: confirmed, sla:critical. The model's "shown" alone is
    ai-informational (security-agent rule 6).

report.py sweep --results DIR --out DIR
    DIR/sweep.json is written by sweep.mjs.

report.py scrub --dir DIR
    Replaces each value in E2E_AI_REDACT (one per line), as written and in
    its JSON-escaped, URL-encoded and HTML-escaped forms, in every file
    under DIR and every member of the zip files there (Playwright traces).

Writes OUT/summary.md and, for tests, OUT/tenant-findings.json; prints
key=value lines for GITHUB_OUTPUT. Text from the model is never printed in
a workflow command: only test titles, counts and URLs the tests chose.
"""

import argparse
import html
import io
import json
import os
import pathlib
import sys
import urllib.parse
import zipfile


def command_text(value):
    """Escape text for a workflow command (::warning ...::text)."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def md_cell(value, limit=200):
    text = " ".join(str(value).split())[:limit]
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def walk(suite, path):
    for spec in suite.get("specs", []):
        for test in spec.get("tests", []):
            yield " > ".join(path + [spec.get("title", "")]), test
    for child in suite.get("suites", []):
        yield from walk(child, path + [child.get("title", "")])


def tests(args):
    report = json.loads(pathlib.Path(args.report).read_text())
    counts = {"total": 0, "passed": 0, "flaky": 0, "failed": 0, "skipped": 0}
    rows = []
    for suite in report.get("suites", []):
        for title, test in walk(suite, []):
            if test.get("projectName") == "setup":
                continue
            status = {"expected": "passed", "unexpected": "failed"}.get(test.get("status"), test.get("status"))
            if status not in counts:
                status = "failed"
            counts["total"] += 1
            counts[status] += 1
            name = f"[{test.get('projectName', '')}] {title}"
            if status == "flaky":
                print(f"::warning title=e2e-ai::{command_text(name)} passed only on its retry: an unstable AI step", file=sys.stderr)
            elif status == "failed":
                print(f"::error title=e2e-ai::{command_text(name)} failed twice: replace the AI step with a deterministic one", file=sys.stderr)
            rows.append((status, name))

    findings = []
    lines = pathlib.Path(args.results, "tenant-isolation.jsonl")
    for line in lines.read_text().splitlines() if lines.is_file() else []:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict) or item.get("shown") is not True:
            continue
        status = item.get("status")
        confirmed = isinstance(status, int) and 200 <= status < 300
        findings.append({"url": str(item.get("url", ""))[:500], "status": status, "confirmed": confirmed})
    confirmed = sum(f["confirmed"] for f in findings)
    if confirmed:
        print(f"::error title=e2e-ai::user 2 read {confirmed} of user 1's objects (HTTP 2xx and shown on the page)", file=sys.stderr)

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "tenant-findings.json").write_text(json.dumps(findings, indent=2))
    md = ["## AI-assisted E2E", "",
          f"{counts['total']} tests: {counts['passed']} passed, {counts['flaky']} passed on retry, "
          f"{counts['failed']} failed twice, {counts['skipped']} skipped.", ""]
    if rows:
        md += ["| Result | Test |", "|---|---|"] + [f"| {s} | {md_cell(n)} |" for s, n in rows] + [""]
    if findings:
        md += ["### Cross-tenant reads", "", "| Object | HTTP | Evidence |", "|---|---|---|"]
        md += [f"| {md_cell(f['url'])} | {f['status']} | {'confirmed' if f['confirmed'] else 'ai-informational'} |" for f in findings]
    (out / "summary.md").write_text("\n".join(md) + "\n")
    for key, value in counts.items():
        print(f"{key}={value}")
    print(f"cross-tenant={confirmed}")
    print(f"cross-tenant-informational={len(findings) - confirmed}")


def sweep(args):
    path = pathlib.Path(args.results, "sweep.json")
    data = json.loads(path.read_text()) if path.is_file() else {}
    if not isinstance(data, dict):
        data = {}
    completed = data.get("completed") is True
    steps = data.get("steps") if isinstance(data.get("steps"), int) else 0
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    md = ["## Pre-release exploratory sweep", "",
          f"{'Finished' if completed else 'Did not finish'} after {steps} step(s). The agent's report and the trace "
          "are in the artefact: triage them under Step 25 before release. They are ai-informational until a person "
          "reproduces a finding.", ""]
    (out / "summary.md").write_text("\n".join(md))
    print(f"completed={'true' if completed else 'false'}")
    print(f"steps={steps}")


def scrub(args):
    forms = set()
    for secret in os.environ.get("E2E_AI_REDACT", "").splitlines():
        if secret.strip():
            forms |= {secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1],
                      urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret), html.escape(secret)}
    # Longest first, so a form that contains another is replaced whole.
    forms = [f.encode() for f in sorted(forms, key=len, reverse=True)]

    def clean(data):
        hits = 0
        for form in forms:
            hits += data.count(form)
            data = data.replace(form, b"[redacted]")
        return data, hits

    total = 0
    for path in pathlib.Path(args.dir).rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        raw = path.read_bytes()
        if zipfile.is_zipfile(path):
            buffer, hits = io.BytesIO(), 0
            with zipfile.ZipFile(path) as src, zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as dst:
                for info in src.infolist():
                    data, n = clean(src.read(info))
                    hits += n
                    dst.writestr(info, data)
            if hits:
                path.write_bytes(buffer.getvalue())
        else:
            data, hits = clean(raw)
            if hits:
                path.write_bytes(data)
        total += hits
    if total:
        print(f"::warning title=e2e-ai::removed {total} copies of the key or a test password from the results", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    t = sub.add_parser("tests")
    t.add_argument("--report", required=True)
    t.add_argument("--results", required=True)
    t.add_argument("--out", required=True)
    s = sub.add_parser("sweep")
    s.add_argument("--results", required=True)
    s.add_argument("--out", required=True)
    c = sub.add_parser("scrub")
    c.add_argument("--dir", required=True)
    args = parser.parse_args()
    try:
        {"tests": tests, "sweep": sweep, "scrub": scrub}[args.mode](args)
    except (OSError, ValueError) as exc:
        print(f"::error title=e2e-ai::cannot read the results: {command_text(type(exc).__name__)}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
