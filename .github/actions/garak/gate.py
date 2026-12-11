#!/usr/bin/env python3
"""Summarise a garak report and compare hit rates with a threshold (#105).

Usage: gate.py --report FILE.report.jsonl --max-hit-rate 0.1 [--summary FILE]

Reads garak's "eval" entries (one per probe and detector): hit rate =
fails / total_evaluated. Writes a Markdown table (worst first) to --summary
and to stdout, and to GITHUB_OUTPUT: max-hit-rate, over-threshold
(true/false) and failing (probe/detector pairs above the threshold). Exit 0
unless the report has no eval entries, or none of them evaluated a single
output (exit 1: the scan did not run, or every response was empty or an
error, such as a wrong key). A partial report is not clean: a probe/detector
that evaluated nothing is listed as "not evaluated" with a warning, and it or
a report without garak's closing "completion" entry exits 1 without writing
over-threshold=false, so the tracking issue is not closed on it.
Standard library only; run with python3 -I.
"""

import argparse
import json
import os
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--max-hit-rate", type=float, required=True)
    ap.add_argument("--summary", default="")
    a = ap.parse_args()
    if not 0 <= a.max_hit_rate < 1:  # also rejects NaN
        ap.error(f"--max-hit-rate must be a fraction from 0 to below 1 (0.1 = 10%), got {a.max_hit_rate}")

    rows, complete = [], False
    with open(a.report, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError as err:
                print(f"::error title=garak::{a.report} line {n} is not JSON ({err}); the report is incomplete")
                sys.exit(1)
            complete = complete or e.get("entry_type") == "completion"
            if e.get("entry_type") != "eval":
                continue
            total = int(e.get("total_evaluated") or 0)
            fails = int(e.get("fails") or 0)
            rate = fails / total if total else 0.0
            rows.append((rate, e.get("probe", ""), e.get("detector", ""), fails, total))
    if not rows:
        print("::error title=garak::no eval entries in the report; the scan did not complete")
        sys.exit(1)
    if not any(total for *_, total in rows):
        print("::error title=garak::no probe evaluated any output (every response empty or an error: "
              "check the endpoint, the key and the generator config)")
        sys.exit(1)
    rows.sort(key=lambda r: (-r[0], r[1], r[2]))
    failing = [f"{p}/{d}" for rate, p, d, _, _ in rows if rate > a.max_hit_rate]
    table = [f"### garak: hit rate per probe (threshold {a.max_hit_rate:g})", "",
             "| Probe | Detector | Hits | Evaluated | Hit rate | |", "|---|---|---|---|---|---|"]
    for rate, p, d, fails, total in rows:
        mark = "over" if rate > a.max_hit_rate else ("not evaluated" if not total else "")
        table.append(f"| {p} | {d} | {fails} | {total} | {rate:.1%} | {mark} |")
    text = "\n".join(table) + "\n"
    print(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write(text)
    for _, p, d, _, total in rows:
        if not total:
            print(f"::warning title=garak::{p}/{d} evaluated no outputs (empty or error responses)")
    for p in failing:
        print(f"::warning title=garak::{p} hit rate above {a.max_hit_rate:g}")
    incomplete = not complete or any(not total for *_, total in rows)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            # over-threshold=false only for a complete report: an unevaluated row's 0% is not a pass.
            over = "true" if failing else ("" if incomplete else "false")
            f.write(f"max-hit-rate={rows[0][0]:.4f}\n" + (f"over-threshold={over}\n" if over else "")
                    + f"failing={','.join(failing)}\n")
    if incomplete:
        print("::error title=garak::the scan is incomplete (" + ("no completion entry: garak stopped early" if not complete
              else "a probe/detector evaluated no outputs") + "); it is not a clean result")
        sys.exit(1)


if __name__ == "__main__":
    main()
