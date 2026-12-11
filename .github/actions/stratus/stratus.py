#!/usr/bin/env python3
"""Stratus Red Team runs for stratus-red-team.yml (issue #178).

  plan   build the technique list from a techniques file and the `stratus:`
         sources of the detection test cases (docs/validation.md section 7)
  guard  exit 1 unless the account or project is in the allowed list
  detonate  warm up and detonate each technique; a refused detonation is
            prevented, a failed warm-up or detonation an error
  check     after the alert window, run the alert check per detonated
            technique and record its outcome (docs/validation.md section 4):
            detected, missed, or logged when there is no check

Clean-up is not here: the workflow runs `stratus cleanup --all` in an
always() step, so it also runs when this script dies.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys

PLATFORMS = ("aws",)  # gcp, azure and kubernetes: add with their auth step
ID_RE = r"(?:aws|gcp|azure|eks|k8s|entra-id)\.[a-z-]+\.[a-z0-9-]+"
OUTCOMES = ("prevented", "detected", "logged", "missed", "error")
# A detonation a guardrail refused (an SCP, permission boundary or deny
# statement) counts as prevented (docs/validation.md section 4). An implicit
# deny is the run's own role lacking the permission: an error, not a control.
EXPLICIT_DENY = re.compile(r"explicit deny", re.I)
ACCESS_DENIED = re.compile(r"AccessDenied|UnauthorizedOperation|not authorized to perform", re.I)
JUDGED = ("prevented", "detected", "missed")
# Access key ids and secret-looking values in Stratus output (the
# credential-access techniques handle keys) are masked before the log.
# 40 or more base64 characters covers secret access keys (40) and session
# tokens (hundreds).
SECRETS = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|[A-Za-z0-9/+=]{40,}")


def fail(msg, code=2):
    print(f"stratus: {msg}", file=sys.stderr)
    sys.exit(code)


def read_test_case(path):
    """technique, source and expect from a test case file.

    shortcut: reads flat `key: value` lines only (the schema in
    docs/validation.md section 7 has no nesting); use a YAML parser if the
    schema grows.
    """
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^(technique|source|expect):\s*(\S+)", line)
            if m:
                out[m.group(1)] = m.group(2).strip("'\"")
    return out


def plan(a):
    techniques = {}
    if a.techniques_file and os.path.isfile(a.techniques_file):
        with open(a.techniques_file, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                tid = line.split("#", 1)[0].strip()
                if tid:
                    techniques.setdefault(tid, {"source": f"{a.techniques_file}:{n}"})
    if a.tests_dir and os.path.isdir(a.tests_dir):
        for name in sorted(os.listdir(a.tests_dir)):
            if not name.endswith((".yml", ".yaml")):
                continue
            tc = read_test_case(os.path.join(a.tests_dir, name))
            if not tc.get("source", "").startswith("stratus:"):
                continue
            tid = tc["source"][len("stratus:"):]
            entry = techniques.setdefault(tid, {"source": os.path.join(a.tests_dir, name)})
            entry.setdefault("rules", []).append({"rule": os.path.splitext(name)[0], "expect": tc.get("expect", "")})
            entry["attack"] = entry.get("attack") or tc.get("technique", "")
    if not techniques:
        fail(f"no techniques: {a.techniques_file or '(no techniques file)'} and {a.tests_dir or '(no tests dir)'} name none")

    known = None
    if a.known:
        with open(a.known, encoding="utf-8") as fh:
            known = set(re.findall(ID_RE, fh.read()))
    errors, out = [], []
    for tid, entry in techniques.items():
        if not re.fullmatch(ID_RE, tid) or tid.split(".", 1)[0] != a.platform:
            errors.append(f"{entry['source']}: {tid!r} is not a {a.platform} Stratus technique id")
        elif known is not None and tid not in known:
            errors.append(f"{entry['source']}: {tid} is not in `stratus list` for this Stratus version")
        else:
            out.append({"technique": tid, "tactic": tid.split(".")[1], "attack": entry.get("attack", ""),
                        "rules": entry.get("rules", []), "source": entry["source"]})
    for e in errors:
        print(f"::error title=stratus::{e}")
    if errors:
        sys.exit(2)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(f"stratus: {len(out)} techniques planned")


def guard(a):
    allowed = [x for x in re.split(r"[\s,]+", a.allowed) if x]
    if not allowed:
        fail("allowed-account-ids is empty", 1)
    if a.account not in allowed:
        fail(f"refusing to run: account or project {a.account!r} is not in allowed-account-ids", 1)
    print(f"stratus: {a.account} is allowed")


def stratus(binary, verb, tid, dry):
    if dry:
        print(f"DRY RUN: {binary} {verb} {tid}")
        return 0, ""
    try:
        p = subprocess.run([binary, verb, tid], capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        return -1, ""
    out = (p.stdout or "") + (p.stderr or "")
    print(f"--- stratus {verb} {tid} (exit {p.returncode})\n{SECRETS.sub('[masked]', out[-4000:])}")
    return p.returncode, out


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detonate(a):
    with open(a.plan, encoding="utf-8") as fh:
        techniques = json.load(fh)
    results = []
    for t in techniques:
        r = dict(t, platform=a.platform, account=a.account, detonated_at="", outcome="error", evidence="")
        rc, out = stratus(a.stratus, "warmup", t["technique"], a.dry_run)
        if rc != 0:  # the prerequisites failed: the run's role, not a control
            r["evidence"] = f"warm-up failed (exit {rc})"
        else:
            r["detonated_at"] = now()
            rc, out = stratus(a.stratus, "detonate", t["technique"], a.dry_run)
            if rc == 0:
                r["outcome"] = "detonated"
            elif EXPLICIT_DENY.search(out):
                r["outcome"], r["evidence"] = "prevented", "detonation refused by an explicit deny"
            elif ACCESS_DENIED.search(out):
                r["evidence"] = f"access denied without an explicit deny: the run's role lacks the permission (exit {rc})"
            else:
                r["evidence"] = f"detonation failed (exit {rc})"
        results.append(r)
        write(a.out, results)  # after each technique: a cancelled run keeps what it detonated
    write(a.out, results)
    print(f"stratus: {sum(r['outcome'] == 'detonated' for r in results)} of {len(results)} techniques detonated")


def check(a):
    with open(a.results, encoding="utf-8") as fh:
        results = json.load(fh)
    for r in results:
        if r["outcome"] != "detonated":
            continue
        if not a.alert_check or a.dry_run:
            r["outcome"] = "logged"
            continue
        try:
            p = subprocess.run([a.alert_check, r["technique"], r["detonated_at"]], capture_output=True, text=True, timeout=300)
            rc, lines = p.returncode, [x for x in (p.stdout or "").splitlines() if x.strip()]
        except (OSError, subprocess.TimeoutExpired) as e:
            rc, lines = -1, [f"alert check could not run: {type(e).__name__}"]
        r["outcome"] = {0: "detected", 1: "missed"}.get(rc, "error")
        r["evidence"] = (lines[-1] if lines else f"alert check exited {rc}")[:300]
    # A rule is stale when the run judged its technique and recorded another
    # outcome than the test case expects; error and logged judge nothing.
    for r in results:
        r["stale_rules"] = [x["rule"] for x in r["rules"]
                            if r["outcome"] in JUDGED and x["expect"] and x["expect"] != r["outcome"]]
    write(a.results, results)
    summary(results, a)
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as fh:
            for o in OUTCOMES:
                fh.write(f"{o}-count={sum(r['outcome'] == o for r in results)}\n")


def write(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def summary(results, a):
    counts = {o: sum(r["outcome"] == o for r in results) for o in OUTCOMES}
    judged = len(results) - counts["error"]
    rate = lambda n: f"{100 * n // judged}%" if judged else "n/a"  # noqa: E731
    lines = [
        f"## Stratus Red Team: {results[0]['platform']} {results[0]['account']}" + (" (dry run)" if a.dry_run else ""),
        "",
        f"Prevention rate {rate(counts['prevented'])}, detection rate {rate(counts['detected'])} "
        f"({judged} techniques with an outcome; " + ", ".join(f"{counts[o]} {o}" for o in OUTCOMES) + ").",
        "",
        "| Technique | Tactic | ATT&CK | Rule | Detonated | Outcome | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        ev = r["evidence"].replace("|", "\\|").replace("`", "")
        rules = ", ".join(x["rule"] for x in r["rules"])
        lines.append(f"| `{r['technique']}` | {r['tactic']} | {r['attack'] or '-'} | {rules or '-'} | "
                     f"{r['detonated_at'] or '-'} | **{r['outcome']}** | {ev or '-'} |")
    unchecked = [r["technique"] for r in results if r["outcome"] == "logged"]
    if unchecked and not a.alert_check and not a.dry_run:
        lines += ["", "No alert check is configured, so every detonated technique is `logged`: set `alert-check-script`."]
    stale = [(x, r) for r in results for x in r["rules"] if x["rule"] in r["stale_rules"]]
    if stale:
        lines += ["", "Stale detection rules (the test case expects another outcome):"]
        lines += [f"- {x['rule']}: expects {x['expect']}, recorded {r['outcome']} (`{r['technique']}`)" for x, r in stale]
    text = "\n".join(lines) + "\n"
    print(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(text)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--platform", choices=PLATFORMS, required=True)
    p.add_argument("--techniques-file", default="")
    p.add_argument("--tests-dir", default="")
    p.add_argument("--known", default="", help="`stratus list` output; every technique must be in it")
    p.add_argument("--out", required=True)
    g = sub.add_parser("guard")
    g.add_argument("--account", required=True)
    g.add_argument("--allowed", required=True)
    d = sub.add_parser("detonate")
    d.add_argument("--plan", required=True)
    d.add_argument("--platform", choices=PLATFORMS, required=True)
    d.add_argument("--account", required=True)
    d.add_argument("--stratus", default="stratus")
    d.add_argument("--dry-run", action="store_true")
    d.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("--results", required=True)
    c.add_argument("--alert-check", default="")
    c.add_argument("--dry-run", action="store_true")
    c.add_argument("--summary", default="")
    c.add_argument("--github-output", default="")
    a = ap.parse_args()
    {"plan": plan, "guard": guard, "detonate": detonate, "check": check}[a.cmd](a)


if __name__ == "__main__":
    main()
