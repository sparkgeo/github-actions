#!/usr/bin/env python3
"""Open or update one fuzz-crash tracking issue per crashing target (issue #76).

Usage: issue.py --report report.json --runtime go --run-url URL --artifact NAME

Reads fuzz.py's report.json and calls gh (GH_TOKEN and GH_REPO from the
environment). A target's issue is found by its exact title among the open
fuzz-crash issues, not by search. It is created on the first crash, and
commented on later only when a crash input with a new sha256 turns up, so an
unfixed crash does not add the same comment every night. Standard library only.
"""

import argparse
import json
import re
import subprocess
import sys

LABEL = "fuzz-crash"


def gh(*args, stdin=None):
    p = subprocess.run(["gh", *args], input=stdin, capture_output=True, text=True)
    if p.returncode != 0:
        hint = ""
        if "403" in p.stderr or "not accessible" in p.stderr:
            hint = " (the calling job needs issues: write, or set open-issue: false)"
        raise SystemExit(f"gh {' '.join(args[:2])} failed{hint}: {p.stderr.strip()}")
    return p.stdout


def fence(text):
    """A code fence longer than any backtick run in text, so a log tail cannot close it."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def body(result, run_url, artifact):
    f = fence(result["log_tail"])
    crashes = "\n".join(f"- `{c['file'].rsplit('/', 1)[-1]}` sha256 `{c['sha256']}`" for c in result["crashes"])
    return (f"Crash input(s) found by the scheduled fuzz run {run_url} (artefact `{artifact}`):\n\n{crashes}\n\n"
            f"Log tail:\n\n{f}\n{result['log_tail']}\n{f}\n\n"
            "Replay the input against the target, fix the parser, and commit the input to the corpus "
            "so every PR replays it (#126).\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--runtime", required=True)
    ap.add_argument("--run-url", required=True)
    ap.add_argument("--artifact", required=True)
    args = ap.parse_args()
    with open(args.report) as fh:
        results = [r for r in json.load(fh)["results"] if r["status"] == "crash"]
    if not results:
        print("no crashing target")
        return 0

    gh("label", "create", LABEL, "--description", "Crash input found by the scheduled fuzz run",
       "--color", "B60205", "--force")
    open_issues = json.loads(gh("issue", "list", "--label", LABEL, "--state", "open", "--limit", "1000",
                                "--json", "number,title"))
    for r in results:
        title = f"fuzz: crash in {r['target']} ({args.runtime})"
        text = body(r, args.run_url, args.artifact)
        number = next((i["number"] for i in open_issues if i["title"] == title), None)
        if number is None:
            print(gh("issue", "create", "--title", title, "--label", LABEL, "--body-file", "-", stdin=text).strip())
            continue
        seen = json.loads(gh("issue", "view", str(number), "--json", "body,comments"))
        history = seen.get("body") or ""
        history += "".join(c.get("body") or "" for c in seen.get("comments") or [])
        if all(c["sha256"] in history for c in r["crashes"]):
            print(f"#{number} already lists every crash input of {r['target']}; no comment")
            continue
        gh("issue", "comment", str(number), "--body-file", "-", stdin=text)
        print(f"updated #{number}: {title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
