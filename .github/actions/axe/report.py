#!/usr/bin/env python3
"""axe-core results to annotations, job summary and an HTML report (issue #70).

Usage: report.py --results results.json --html report.html [--fail-on-violations]
                 [--expected-pages N] [--output summary.json]

results.json is the array `@axe-core/cli --save` writes: one entry per URL
with violations, passes, incomplete and inapplicable. Every failing element
becomes a PR annotation (error, or warning in report-only mode); the job
summary lists violations per URL by impact and rule; report.html is the
same table with the offending HTML and the fix summary.

Counts: a violation is one rule failing on one page (violation-count, the
gate); an element is one failing node of it (element-count, one annotation
each).

Exit 1 when --fail-on-violations is set and any violation exists, and in
either mode when the results are unreadable or hold a different number of
pages than --expected-pages (a page axe skipped is not a clean page).
Standard library only.
"""

import argparse
import html
import json
import os
import sys
from collections import namedtuple

IMPACTS = ["critical", "serious", "moderate", "minor"]

Row = namedtuple("Row", "url impact rule help link elements")
Page = namedtuple("Page", "url violations elements incomplete")


def esc_data(text):
    """Workflow-command message escaping, as @actions/core does."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(text):
    return esc_data(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """One markdown table cell: no line breaks, pipes or raw tags."""
    flat = " ".join(str(text).split())
    return html.escape(flat, quote=False).replace("|", "\\|")


def target_str(node):
    """axe targets are selectors, or lists of them for iframes and shadow DOM."""
    parts = []
    for t in node.get("target", []):
        parts.append(" >> ".join(map(str, t)) if isinstance(t, list) else str(t))
    return ", ".join(parts)


def safe_link(url):
    return url if str(url).startswith("https://") else ""


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            results = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"::error title=a11y::cannot read axe results {esc_data(path)}: {esc_data(exc)}")
    if isinstance(results, dict):
        results = [results]
    if not isinstance(results, list) or not all(isinstance(p, dict) for p in results):
        raise SystemExit("::error title=a11y::axe results are not a list of page results")
    return results


def collect(results, level):
    """Print one annotation per failing element; return per-page and per-rule records."""
    pages, rows = [], []
    for page in results:
        url = page.get("url", "")
        violations = page.get("violations", [])
        pages.append(Page(url, len(violations), sum(len(v.get("nodes", [])) for v in violations), len(page.get("incomplete", []))))
        for v in violations:
            impact = v.get("impact") or "minor"
            nodes = v.get("nodes", [])
            rows.append(Row(url, impact, v.get("id", ""), v.get("help", ""), v.get("helpUrl", ""), len(nodes)))
            title = esc_prop(f"a11y {v.get('id', '')} ({impact})")
            for n in nodes:
                print(f"::{level} title={title}::{esc_data(url)}: {esc_data(v.get('help', ''))}: {esc_data(target_str(n))}")
    return pages, rows


def summary_md(pages, rows, fail):
    total = len(rows)
    by_impact = {i: sum(1 for r in rows if r.impact == i) for i in IMPACTS}
    elements = sum(p.elements for p in pages)
    head = f"## Accessibility scan: {len(pages)} page(s), {total} violation(s)"
    if total:
        head += f" on {elements} element(s) ({', '.join(f'{by_impact[i]} {i}' for i in IMPACTS if by_impact[i])})"
    lines = [head, "", "| Page | Violations | Elements | Incomplete |", "|---|---|---|---|"]
    lines += [f"| {cell(p.url)} | {p.violations} | {p.elements} | {p.incomplete} |" for p in pages]
    if rows:
        lines += ["", "| Page | Impact | Rule | Elements | Fix |", "|---|---|---|---|---|"]
        for r in sorted(rows, key=lambda r: (IMPACTS.index(r.impact) if r.impact in IMPACTS else 9, r.url)):
            rule = f"[`{cell(r.rule)}`]({safe_link(r.link)})" if safe_link(r.link) else f"`{cell(r.rule)}`"
            lines.append(f"| {cell(r.url)} | {cell(r.impact)} | {rule} | {r.elements} | {cell(r.help)} |")
    if not fail and total:
        lines += ["", "Report-only mode: violations do not fail the job. Set `fail-on-violations: true` to gate."]
    return "\n".join(lines) + "\n", by_impact


def html_report(results, total):
    e = html.escape
    parts = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Accessibility report</title>",
             "<style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3rem .6rem;vertical-align:top}",
             "code{white-space:pre-wrap}.critical{color:#b00}.serious{color:#c60}.moderate{color:#960}.minor{color:#666}</style></head><body>",
             f"<h1>Accessibility report</h1><p>{len(results)} page(s), {total} violation(s).</p>"]
    for page in results:
        parts.append(f"<h2>{e(page.get('url', ''))}</h2><p>{len(page.get('violations', []))} violation(s), {len(page.get('passes', []))} rule(s) passed, "
                     f"{len(page.get('incomplete', []))} needing review.</p>")
        for v in page.get("violations", []):
            impact = e(v.get("impact") or "minor")
            link = safe_link(v.get("helpUrl", ""))
            anchor = f' <a href="{e(link)}">rule page</a>' if link else ""
            parts.append(f"<h3 class=\"{impact}\">{e(v.get('id', ''))} ({impact}): {e(v.get('help', ''))}</h3>"
                         f"<p>{e(v.get('description', ''))}{anchor}</p>"
                         "<table><tr><th>Element</th><th>HTML</th><th>Fix</th></tr>")
            for n in v.get("nodes", []):
                parts.append(f"<tr><td><code>{e(target_str(n))}</code></td>"
                             f"<td><code>{e(n.get('html', ''))}</code></td><td><code>{e(n.get('failureSummary', ''))}</code></td></tr>")
            parts.append("</table>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--html", default="")
    ap.add_argument("--fail-on-violations", action="store_true")
    ap.add_argument("--expected-pages", type=int)
    ap.add_argument("--output")
    args = ap.parse_args()

    results = load(args.results)
    pages, rows = collect(results, "error" if args.fail_on_violations else "warning")
    text, by_impact = summary_md(pages, rows, args.fail_on_violations)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(results, len(rows)))

    elements = sum(p.elements for p in pages)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"violation-count={len(rows)}\nelement-count={elements}\npage-count={len(pages)}\n")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"pages": [p._asdict() for p in pages], "by_impact": by_impact,
                       "total": len(rows), "elements": elements}, fh, indent=1)
            fh.write("\n")

    if args.expected_pages is not None and len(pages) != args.expected_pages:
        print(f"::error title=a11y::axe returned {len(pages)} page result(s) for {args.expected_pages} URL(s); "
              "a page it did not audit is not a clean page")
        return 1
    return 1 if args.fail_on_violations and rows else 0


if __name__ == "__main__":
    sys.exit(main())
