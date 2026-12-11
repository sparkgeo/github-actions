"""Report cdk-nag resilience findings from CDK's validation report (issue #94).

Usage: report.py --report cdk.out/validation-report.json --rules RULES
                 [--strict STRICT] [--min-reason 20] [--root DIR] [--comment OUT.md]

cdk-nag 3 runs as a CDK policy-validation plugin and writes its results into
the cloud assembly's validation-report.json. This keeps the NIST 800-53 rev 5
violations whose rule is in RULES (comma-separated names without the
"NIST.800.53.R5-" prefix, or a file of one name per line), annotates each at
the file and line in the app that created the construct, and fails when a
rule in STRICT is violated. An acknowledgement (Validations.of().acknowledge)
whose reason is shorter than --min-reason characters is reported, and for a
strict rule it does not count as acknowledged. Writes a Markdown summary to
--comment (at most MAX_ROWS table rows; the job summary has them all) and
prints violation-count, acknowledged-count, weak-count and blocking-count for
GITHUB_OUTPUT. Exits 0, 1 (a strict rule blocks) or 2 (a rules file that does
not exist, an unreadable report, or STRICT set and no NIST 800-53 plugin
report, so the strict rules were never evaluated).
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

PREFIX = "NIST.800.53.R5-"
FRAME = re.compile(r"\(?(/[^():\s]+):(\d+):\d+\)?")
RULE = re.compile(r"^[A-Z][A-Za-z0-9]+$")
MAX_ROWS = 200  # a PR comment over 65536 characters is refused


def fail(msg):
    print(f"::error title=dr-check-cdk::{msg}", file=sys.stderr)
    sys.exit(2)


def msg(text):
    """Workflow-command message: %, CR and LF would end or forge the command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    """Workflow-command property value: also , and :."""
    return msg(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """Markdown table cell: a pipe, a newline or a backtick would break the row."""
    return " ".join(str(text).split()).replace("|", "\\|").replace("`", "'")


def names(value, what):
    path = Path(value)
    if value and path.is_file():
        text = path.read_text()
    elif value and ("/" in value or value.endswith(".txt")):
        fail(f"{what} file {value} does not exist")
    else:
        text = value
    # A comment runs from # to the end of its line, so commas in comment text are not separators.
    text = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    found = {n.strip().removeprefix(PREFIX) for n in re.split(r"[,\n]", text) if n.strip()}
    bad = sorted(n for n in found if not RULE.match(n))
    if bad:
        fail(f"{what} has names that are not cdk-nag rule names (letters and digits, e.g. RDSMultiAZSupport): {', '.join(bad)}")
    return found


def location(construct, root):
    # The first stack frame inside the app (not node_modules) is where the construct was created.
    for trace in construct.get("stackTraces", []):
        for match in FRAME.finditer(trace):
            path = Path(match.group(1))
            if "node_modules" in path.parts or "site-packages" in path.parts:
                continue
            try:
                return os.path.relpath(path.resolve(), Path.cwd()), match.group(2)
            except ValueError:
                return str(path), match.group(2)
    return root, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--strict", default="")
    ap.add_argument("--min-reason", type=int, default=20)
    ap.add_argument("--root", default=".")
    ap.add_argument("--comment", default="")
    args = ap.parse_args()

    rules, strict = names(args.rules, "rules"), names(args.strict, "strict-rules")
    unknown = strict - rules
    if unknown:
        print(f"::warning title=dr-check-cdk::strict-rules not in the reported rules, added: {', '.join(sorted(unknown))}",
              file=sys.stderr)
        rules |= unknown
    try:
        report = json.loads(Path(args.report).read_text())
    except (OSError, ValueError) as err:
        fail(f"cannot read {args.report}: {err}")
    rows, counts = [], {"violation": 0, "acknowledged": 0, "weak": 0, "blocking": 0}
    nist = [p for p in report.get("pluginReports", []) if p.get("pluginName", "").startswith("NIST.800.53.R5")]
    if not nist and strict:
        # Clean and unregistered look the same here; a gate that cannot tell them apart must not pass.
        fail("strict-rules are set but the validation report has no NIST.800.53.R5 plugin report, so they were not "
             "checked. The app must add NIST80053R5Checks when CDK_NAG=1 (see docs/examples/dr/cdk).")
    if not nist:
        # aws-cdk-lib writes the report on every synth (its CloudFormation Validate plugin always runs) and leaves
        # out a plugin with nothing to say, so no NIST report means a fully clean app or cdk-nag not registered.
        print("::warning title=dr-check-cdk::the validation report has no NIST.800.53.R5 plugin report. Either the "
              "app has no NIST 800-53 findings at all, or it does not add NIST80053R5Checks when CDK_NAG=1 "
              "(see docs/examples/dr/cdk).", file=sys.stderr)
    for plugin in nist:
        for kind, entries in (("violation", plugin.get("violations", [])),
                              ("acknowledged", plugin.get("suppressedViolations", []))):
            for v in entries:
                rule = v.get("ruleName", "").removeprefix(PREFIX)
                # A rule with several findings is named Rule[finding]; match it on Rule.
                if rule.split("[", 1)[0] not in rules:
                    continue
                reason = (v.get("reason") or "").strip()
                weak = kind == "acknowledged" and len(reason) < args.min_reason
                for c in v.get("violatingConstructs", []):
                    path, line = location(c, args.root)
                    where = f"file={prop(path)}" + (f",line={line}" if line else "")
                    blocks = rule.split("[", 1)[0] in strict and (kind == "violation" or weak)
                    counts[kind] += 1
                    counts["weak"] += weak
                    counts["blocking"] += blocks
                    construct = c.get("constructPath", "")
                    if kind == "violation":
                        level = "error" if blocks else "warning"
                        print(f"::{level} {where},title={prop('cdk-nag ' + rule)}::{msg(construct)}: "
                              f"{msg(v.get('description', '')[:300])}", file=sys.stderr)
                        status = "blocks" if blocks else "reported"
                    elif weak:
                        level = "error" if blocks else "warning"
                        print(f"::{level} {where},title={prop('cdk-nag ' + rule)} acknowledged without a real reason::"
                              f"{msg(construct)}: reason '{msg(reason)}' is under {args.min_reason} characters", file=sys.stderr)
                        status = "acknowledged, reason too short" + (" (blocks)" if blocks else "")
                    else:
                        status = f"acknowledged: {reason[:300]}"
                    rows.append(f"| `{rule}` | `{cell(construct)}` | {cell(path)}{':' + line if line else ''} | {cell(status)} |")

    totals = (f"{counts['violation']} violation(s), {counts['acknowledged']} acknowledged "
              f"({counts['weak']} with a reason under {args.min_reason} characters), {counts['blocking']} blocking.")
    lines = [f"<!-- dr-check-cdk {cell(args.root)} -->", "### DR check (cdk-nag, NIST 800-53 rev 5 resilience rules)", "", totals, ""]
    if strict:
        lines += [f"Strict rules: {', '.join(sorted(strict))}", ""]
    table = ["| Rule | Construct | Defined at | Status |", "|---|---|---|---|"]
    if not nist:
        lines.append("No NIST 800-53 plugin report: the app is clean, or it does not add NIST80053R5Checks "
                     "when CDK_NAG=1.")
    elif not rows:
        lines.append("No findings for the resilience rules.")
    full = "\n".join(lines + (table + rows if rows else [])) + "\n"
    if args.comment:
        short = lines + (table + rows[:MAX_ROWS] if rows else [])
        if len(rows) > MAX_ROWS:
            short += ["", f"{len(rows) - MAX_ROWS} more row(s) are in the job summary."]
        Path(args.comment).write_text("\n".join(short) + "\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write(full)
    for key in ("violation", "acknowledged", "weak", "blocking"):
        print(f"{key}-count={counts[key]}")
    return 1 if counts["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
