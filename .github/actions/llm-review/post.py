#!/usr/bin/env python3
"""Build the COMMENT review for sast-llm-review.yml's posting job (#181).

Reads review.py's findings file and the PR's existing review comments, and
writes the payload for POST /repos/{repo}/pulls/{n}/reviews. The event is
always COMMENT (docs/ai-security-agent-rule.md, rule 5). Labels and
severities come from fixed lists; the model's text is escaped so it cannot
mention people, embed images, hide text in HTML or disguise links (rule 11).

A finding already posted on this PR (same file and category) is skipped, so
a new push does not repeat it. Prints "comments=N body=0|1"; with nothing
new to say it writes no payload.
"""

import argparse
import hashlib
import json
import re
import sys

SEVERITIES = ["critical", "high", "medium", "low"]
CATEGORIES = ["authz", "authn", "injection", "secrets", "crypto", "deserialization", "ssrf", "data-exposure", "other"]
MARK = "<!-- sparkgeo-llm-review"


BODY_LIMIT = 60000  # GitHub rejects a review body or comment over 65536 characters
ZW = "\u200b"


def escape(text):
    """Model text, inert as Markdown: no mentions, issue links, images, HTML,
    links of any form, or code fences."""
    text = str(text or "")
    for old, new in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("[", "\\["), ("]", "\\]"),
                     ("@", "@" + ZW), ("://", ":/" + ZW + "/"), ("www.", "www" + ZW + "."), ("```", "`" + ZW + "``")):
        text = text.replace(old, new)
    return re.sub(r"#(?=\d)", "#" + ZW, text)


def cap(text, limit=BODY_LIMIT):
    return text if len(text) <= limit else text[: limit - 40] + "\n\n(cut at GitHub's size limit)"


def fingerprint(f):
    return hashlib.sha256(f"{f['path']}|{f['category']}".encode()).hexdigest()[:16]


def render(f):
    kind = "traced path" if f["traced"] else "informational: no traced path from input to sink"
    return (
        f"**{f['severity'].capitalize()}** · `{f['category']}` · {kind}\n\n"
        f"**{escape(f['title'])}**\n\n{escape(f['explanation'])}\n\n"
        f"Path: {escape(f['trace'])}"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--existing", required=True, help="JSON array: the PR's review comments and reviews")
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--no-inline", action="store_true", help="put every finding in the review body")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    with open(a.findings, encoding="utf-8") as fh:
        res = json.load(fh)
    with open(a.existing, encoding="utf-8") as fh:
        existing = json.load(fh)
    # Markers at a line start in earlier review comments and review bodies.
    seen = {b.split("-->", 1)[0] for c in existing for b in str(c.get("body") or "").split("\n") if b.startswith(MARK)}

    def fresh(items):
        out = []
        for f in items:
            if f.get("severity") not in SEVERITIES or f.get("category") not in CATEGORIES:
                continue
            tag = f"{MARK}:{fingerprint(f)} "
            if tag not in seen:
                out.append((tag, f))
        return out

    inline, body_items = fresh(res.get("findings", [])), fresh(res.get("unplaced", []))
    if a.no_inline:
        inline, body_items = [], inline + body_items

    comments = [
        {"path": f["path"], "line": f["line"], "side": "RIGHT", "body": cap(f"{tag}-->\n{render(f)}")}
        for tag, f in inline
    ]
    lines = []
    for tag, f in body_items:
        where = f"`{escape(f['path'])}`" + (f":{f['line']}" if f.get("line") else "")
        # Every line of the item indented, so model text cannot leave the list.
        lines.append(f"{tag}-->\n- {where}: " + render(f).replace("\n\n", "\n").replace("\n", "\n  "))

    if not comments and not lines:
        print("comments=0 body=0")
        return

    model = escape(res.get("model", ""))
    body = [
        f"{MARK} -->",
        f"**LLM security review** (`{model}`, advisory). It never blocks the merge: the scanners, the tests and "
        "the reviewers do. A finding marked informational has no traced path from input to sink.",
        "",
        "React 👍 on a finding you confirm and 👎 on one you dismiss: the counts measure this reviewer's precision.",
    ]
    if lines:
        body += ["", "Findings not on a changed line:", ""]
        size = sum(len(b) + 1 for b in body)
        for i, item in enumerate(lines):
            if size + len(item) + 200 > BODY_LIMIT:
                body.append(f"\n{len(lines) - i} more findings left out at GitHub's size limit; see the run's artifact.")
                break
            body.append(item)
            size += len(item) + 1
    payload = {"commit_id": a.head_sha, "event": "COMMENT", "body": "\n".join(body), "comments": comments}
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    print(f"comments={len(comments)} body={1 if lines else 0}")


if __name__ == "__main__":
    sys.exit(main())
