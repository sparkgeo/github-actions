"""Gate nuclei JSON export results on severity (issue #66).

Usage: gate.py --results nuclei.json --fail-on-severity critical|high|medium|low|none

One annotation per finding: an error when it is at or above fail-on-severity
(docs/gate-policy.md; nuclei's critical, high, medium and low map one to one,
info and unknown never block), a warning otherwise. Prints critical-count, high-count, medium-count,
low-count, info-count and blocking-count for GITHUB_OUTPUT; exits 1 when a
finding blocks. An empty export means no findings; a missing one fails, because nuclei
always writes it.
"""

import argparse
import json
import os
import sys
from pathlib import Path

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def esc(text, prop=False):
    """Escape workflow-command text (and, for properties, ':' and ',')."""
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def cell(text):
    """One Markdown table cell: no line breaks, no column separators."""
    return " ".join(str(text).split()).replace("|", "\\|")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--fail-on-severity", default="high", choices=["critical", "high", "medium", "low", "none"])
    args = ap.parse_args()

    path = Path(args.results)
    try:
        text = path.read_text().strip()
        findings = json.loads(text) if text else []
        if not isinstance(findings, list):
            raise ValueError("the export is not a JSON list")
    except (OSError, ValueError) as err:
        sys.exit(f"::error title=nuclei::cannot read the nuclei export {esc(args.results)}: {esc(err)}")
    threshold = RANK.get(args.fail_on_severity, 99)
    counts = dict.fromkeys(RANK, 0)
    blocking = 0
    rows = []
    for f in findings:
        info = f.get("info", {})
        sev = str(info.get("severity", "info")).lower()
        rank = RANK.get(sev, 0)
        counts[sev if sev in counts else "info"] += 1
        blocks = rank >= max(threshold, 1)  # info never blocks
        blocking += blocks
        name = info.get("name", f.get("template-id", ""))
        where = f.get("matched-at") or f.get("host", "")
        level = "error" if blocks else "warning"
        tid = f.get("template-id", "")
        print(f"::{level} title={esc(f'nuclei {sev} {tid}', True)}::{esc(f'{name} at {where}')}", file=sys.stderr)
        rows.append((-rank, f"| {cell(sev)} | {cell(tid)} | {cell(name)} | {cell(where)} | {'blocks' if blocks else 'reported'} |"))

    summary = [f"### Nuclei (fail-on-severity: {args.fail_on_severity})", "",
               ", ".join(f"{k} {v}" for k, v in counts.items()) + f"; {blocking} blocking.", ""]
    if rows:
        summary += ["| Severity | Template | Finding | Matched at | Status |", "|---|---|---|---|---|",
                    *(line for _, line in sorted(rows))]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(summary) + "\n")
    for key, value in counts.items():
        print(f"{key}-count={value}")
    print(f"blocking-count={blocking}")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
