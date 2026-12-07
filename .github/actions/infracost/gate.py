#!/usr/bin/env python3
"""Cost threshold gate over Infracost JSON output (issue #91).

Usage: gate.py --json diff.json [--max-monthly-increase USD] [--max-percent-increase PCT]
               [--usage-file PATH] [--snippet FILE]

Reads totalMonthlyCost, pastTotalMonthlyCost, diffTotalMonthlyCost and
summary.totalUsageBasedResources. Fails (exit 1) when the monthly delta is
positive and exceeds the USD cap, or exceeds the percent cap of the base
total (a zero base with any increase counts as exceeded). Both caps at zero
is comment-only. Decreases never fail. Warns when usage-based resources are
present and no usage file was given or the given one is missing. Writes a
markdown snippet for the PR comment and the step summary. Outputs:
monthly-diff and monthly-total (USD, two decimals, diff signed), percent-change
(one decimal, or n/a on a $0 base), threshold (display text, or none), gate
(passed, failed or comment-only: the value to branch on).
Exit 2, before any gate decision, on a missing or unreadable file, JSON that
is not an object, a missing or non-numeric totalMonthlyCost or
diffTotalMonthlyCost, or a threshold that is not a finite number >= 0 (an
empty threshold means 0), a currency other than USD (the caps are USD), or
a project Infracost could not price (projects[].metadata.errors, except code
106, a path with no IaC). A null pastTotalMonthlyCost means a $0 base. The
delta is compared in cents and the percent to one decimal, the same values
the messages show.
Standard library only; python3 -I.
"""

import argparse
import json
import os
import sys
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path

TITLE = "infracost"
EMPTY_PATH = 106  # Infracost diag code for a path with no IaC; not a pricing failure
CENT, TENTH = Decimal("0.01"), Decimal("0.1")


def money(d):
    sign = "-" if d < 0 else "+"
    return f"{sign}${abs(d):,.2f}"


class Invalid(Exception):
    pass


def esc(msg):
    """Workflow-command escaping so a path or value cannot end the annotation early."""
    return str(msg).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotate(level, msg):
    print(f"::{level} title={TITLE}::{esc(msg)}")


def number(v, what, null=None):
    """Finite Decimal from an Infracost cost (a string or number); null -> `null`, or Invalid when None."""
    if v is None and null is not None:
        return null
    if isinstance(v, bool) or not isinstance(v, (str, int, float)):
        raise Invalid(f"{what} is {json.dumps(v)}, not a number")
    try:
        d = Decimal(str(v).strip())
    except InvalidOperation:
        raise Invalid(f"{what} is {json.dumps(v)}, not a number") from None
    if not d.is_finite():
        raise Invalid(f"{what} is {v}, not a finite number")
    return d


def parse_cap(v, name):
    d = number(v or "0", f"--{name}")
    if d < 0:
        raise Invalid(f"--{name} is {v}; use 0 to turn the cap off")
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--max-monthly-increase", default="0")
    ap.add_argument("--max-percent-increase", default="0")
    ap.add_argument("--usage-file", default="")
    ap.add_argument("--snippet", default="")
    args = ap.parse_args()
    path = Path(args.json)
    try:
        args.max_monthly_increase = parse_cap(args.max_monthly_increase, "max-monthly-increase")
        args.max_percent_increase = parse_cap(args.max_percent_increase, "max-percent-increase")
        if not path.is_file():
            raise Invalid(f"Infracost JSON {path} not found")
        try:
            data = json.loads(path.read_text())
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise Invalid(f"cannot read {path}: {exc}") from None
        if not isinstance(data, dict):
            raise Invalid(f"{path} is not an Infracost JSON object")
        total = number(data.get("totalMonthlyCost"), "totalMonthlyCost")
        diff = number(data.get("diffTotalMonthlyCost"), "diffTotalMonthlyCost")
        past = number(data.get("pastTotalMonthlyCost"), "pastTotalMonthlyCost", null=Decimal(0))
        currency = data.get("currency") or "USD"
        if currency != "USD":
            raise Invalid(f"Infracost currency is {json.dumps(currency)}; the caps are USD, so run Infracost with USD")
        projects = data.get("projects") or []
        broken = [p for p in projects if isinstance(p, dict)
                  for e in ((p.get("metadata") or {}).get("errors") or [])
                  if not (isinstance(e, dict) and e.get("code") == EMPTY_PATH)]
        if broken:
            p = broken[0]
            raise Invalid(f"Infracost could not price {len(broken)} project(s), so the totals are incomplete; "
                          f"first: {json.dumps(p.get('name'))}: "
                          f"{json.dumps(((p.get('metadata') or {}).get('errors') or [{}])[0].get('message'))}")
        summary = data.get("summary") or {}
        usage_based = int(summary.get("totalUsageBasedResources") or 0) if isinstance(summary, dict) else 0
    except (Invalid, ValueError, TypeError) as exc:
        annotate("error", exc)
        return 2

    diff = diff.quantize(CENT, ROUND_HALF_UP)
    percent = (diff / past * 100).quantize(TENTH, ROUND_HALF_UP) if past > 0 else None
    percent_text = f"{percent:+.1f}%" if percent is not None else "n/a"

    checks, failures = [], []
    if args.max_monthly_increase > 0:
        exceeded = diff > args.max_monthly_increase
        checks.append(f"max monthly increase ${args.max_monthly_increase:,.2f} ({'exceeded' if exceeded else 'within'})")
        if exceeded:
            failures.append(f"monthly increase ${diff:,.2f} exceeds the ${args.max_monthly_increase:,.2f} cap")
    if args.max_percent_increase > 0:
        if diff <= 0:
            exceeded = False
        elif percent is None:
            exceeded = True
        else:
            exceeded = percent > args.max_percent_increase
        checks.append(f"max percent increase {args.max_percent_increase:g}% ({'exceeded' if exceeded else 'within'})")
        if exceeded:
            shown = f"{percent:.1f}%" if percent is not None else "an increase from a $0.00 base"
            failures.append(f"monthly increase of {shown} exceeds the {args.max_percent_increase:g}% cap")

    if not checks:
        gate, threshold = "comment-only", "none"
        head = "Cost gate: comment-only (no threshold set)"
    else:
        gate = "failed" if failures else "passed"
        threshold = ", ".join(checks)
        head = f"Cost gate: {gate}; threshold applied: {threshold}"
    line = f"{head}; monthly change {money(diff)} ({percent_text}), new total ${total:,.2f}/month."

    warnings = []
    if usage_based:
        if not args.usage_file:
            warnings.append(f"{usage_based} usage-based resources have no usage estimates; add an infracost-usage.yml "
                            "at the repo root (https://github.com/sparkgeo/github-actions/blob/main/docs/cost-gate.md) "
                            "or their cost shows as $0")
        elif not Path(args.usage_file).is_file():
            shown = json.dumps(args.usage_file)[1:-1]  # one line: the snippet is printed to the log too
            warnings.append(f"usage file `{shown}` not found; {usage_based} usage-based resources show as $0")
    for w in warnings:
        annotate("warning", w)
    for f in failures:
        annotate("error", f)

    snippet = [line] + [f"⚠️ {w}" for w in warnings]
    text = "\n\n".join(snippet) + "\n"
    print(text)
    if args.snippet:
        Path(args.snippet).write_text(text)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text + "\n")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write(f"monthly-diff={diff:.2f}\nmonthly-total={total:.2f}\n"
                     f"percent-change={f'{percent:.1f}' if percent is not None else 'n/a'}\n"
                     f"threshold={threshold}\ngate={gate}\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
