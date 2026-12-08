#!/usr/bin/env python3
"""Model checking support for the tlaplus and alloy composites (issue #130).

Usage:
  models.py select   --specs-dir DIR [--changed changed.txt] [--map verify-map.json] --output specs.txt
  models.py tlc      --log tlc.txt --spec X.tla --rc N --output tla-X.json
  models.py apalache --log apalache.txt --spec X.tla --rc N --output apalache-X.json
  models.py alloy    --receipt receipt.json --spec X.als --solutions DIR --output alloy-X.json
  models.py brief    --art DIR [--gate]

select: the specs to check. Without a changed list (push, schedule) every
.tla with a sibling .cfg and every .als under specs-dir; with one, the
changed .tla/.cfg/.als files plus the specs whose verify.yml `covers` code
changed (verify-map.json `stale_models`). A .tla without a sibling .cfg is
skipped, as in verify-brief.yml.
tlc: parses TLC output: the violated invariant or property, deadlock, the
error trace (state number, action, variables) and the state counts.
apalache: parses `apalache-mc check` output (NoError, a violation, or an
error such as a missing type annotation).
alloy: reads Alloy's receipt.json: a `check` with a solution is a
counterexample; a `run` without one is vacuous (the facts admit no
instance, so every check passes trivially). An `expect` clause overrides
both (`expect 1` on a check documents a known flaw, `expect 0` on a run an
intended impossibility). The counterexample's rendered instance is kept.
brief: merges tla-*.json, apalache-*.json, alloy-*.json and stale.json
into verify-brief.md (first line the <!-- verify-models --> marker the
report job finds its comment by), summary.json (only the fields this
workflow owns per policies/verification/summary.schema.json: tla, apalache,
alloy (0 or 1, null when none ran), strict, tool "models") and gate.json
(tier, fail, warn), and gates on any violation, vacuous run, error or time
out. A spec listed in tla-specs.txt / als-specs.txt with no result, or a
result that does not parse, blocks; a .tla with no sibling .cfg
(skipped.txt) warns. Stdlib only.
"""

import argparse
import html
import json
import os
import re
import sys


MARKER = "<!-- verify-models -->"


def esc(text):
    """Workflow-command data: one line, so a message cannot start a command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    """Workflow-command property value (file=...): also escape ':' and ','."""
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """A markdown table cell: '|' (TLA+ records use |->) would end it."""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def glob_match(path, pattern):
    """Gitignore-style, as verify-map: ** spans directories."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"; i += 3; continue
        if pattern.startswith("**", i):
            out += ".*"; i += 2; continue
        c = pattern[i]
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return re.fullmatch(out, path) is not None


def lines(p):
    try:
        with open(p, encoding="utf-8", errors="ignore") as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []


def select(a):
    root = a.specs_dir.rstrip("/")
    every = []
    for d, _, files in os.walk(root):
        for f in sorted(files):
            p = os.path.normpath(os.path.join(d, f))
            if f.endswith(".tla") and os.path.isfile(p[:-4] + ".cfg"):
                every.append(p)
            elif f.endswith(".als"):
                every.append(p)
    every.sort()
    stale = []
    if a.map and os.path.isfile(a.map):
        with open(a.map, encoding="utf-8") as fh:
            stale = json.load(fh).get("stale_models", [])
    if not a.changed:
        chosen = every
    else:
        changed = set(lines(a.changed))
        chosen = []
        for p in every:
            sib = p[:-4] + ".cfg" if p.endswith(".tla") else None
            hit = p in changed or (sib in changed) or any(p.endswith("/" + c) or c.endswith("/" + p) for c in changed)
            hit = hit or any(glob_match(p, s["model"]) or p.endswith("/" + s["model"]) for s in stale)
            if hit:
                chosen.append(p)
    with open(a.output, "w") as fh:
        fh.write("".join(c + "\n" for c in chosen))
    if a.stale_output:
        with open(a.stale_output, "w") as fh:
            json.dump(stale, fh, indent=1)
    print(f"  {len(chosen)} of {len(every)} spec(s) selected; {len(stale)} model(s) whose covered code changed")
    return 0


STATE = re.compile(r"^State (\d+): <(.*?)>\s*$")


def tlc(a):
    out = {"spec": a.spec, "rc": a.rc, "violation": None, "kind": None, "trace": [], "distinct": None, "generated": None,
           "completed": False, "timeout": a.rc == 124}
    cur = None
    in_trace = False
    for l in open(a.log, encoding="utf-8", errors="ignore").read().splitlines():
        m = re.match(r"^Error: Invariant (\S+) is violated", l)
        if m:
            out["violation"], out["kind"] = m.group(1), "invariant"
        m = re.match(r"^Error: (?:Temporal properties were violated|Action property (\S+) is violated)", l)
        if m:
            out["violation"], out["kind"] = m.group(1) or "temporal property", "property"
        if l.startswith("Error: Deadlock reached"):
            out["violation"], out["kind"] = "deadlock", "deadlock"
        if l.startswith("Error: The behavior up to this point is:") or l.startswith("Error: The following behavior constitutes a counter-example:"):
            in_trace = True
            continue
        m = STATE.match(l)
        if in_trace and m:
            act = m.group(2)
            act = "Initial predicate" if act.startswith("Initial") else act.split(" line ")[0]
            cur = {"n": int(m.group(1)), "action": act, "vars": {}}
            out["trace"].append(cur)
            continue
        if in_trace and cur is not None and l.startswith("/\\ ") and " = " in l:
            k, v = l[3:].split(" = ", 1)
            cur["vars"][k.strip()] = v.strip()
            continue
        if in_trace and cur is not None and l.strip() == "" :
            continue
        if re.search(r"Back to state|Stuttering", l) and in_trace:
            out["trace"].append({"n": len(out["trace"]) + 1, "action": l.strip().strip("<>"), "vars": {}})
            continue
        m = re.search(r"(\d+) states generated, (\d+) distinct states found", l)
        if m:
            out["generated"], out["distinct"] = int(m.group(1)), int(m.group(2))
            in_trace = False
        if l.startswith("Model checking completed."):
            out["completed"] = True
        if out["kind"] is None and a.rc not in (0, 124) and l.startswith("Error:") and "behavior" not in l:
            out["kind"], out["violation"] = "error", l[len("Error:"):].strip()[:300]
    if a.rc not in (0, 124) and out["kind"] is None:
        out["kind"], out["violation"] = "error", f"TLC exited {a.rc}"
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    what = ("time out" if out["timeout"] else f"{out['kind']} {out['violation']}" if out["kind"] else "no error")
    print(f"  {a.spec}: {what}; {out['distinct']} distinct state(s)")
    if out["kind"] or out["timeout"]:
        print(f"::error file={prop(a.spec)},title=TLC {out['kind'] or 'time out'}::{esc(out['violation'] or 'model checking did not finish within the time limit')}")
    return 0


def apalache(a):
    txt = open(a.log, encoding="utf-8", errors="ignore").read()
    m = re.search(r"EXITCODE: (\w+)(?: \((\d+)\))?", txt)
    status = "NoError" if "The outcome is: NoError" in txt else None
    viol = re.search(r"State \d+: (?:state invariant|action invariant|trace invariant) \d+ violated", txt) or re.search(r"(?:Invariant|invariant) (\S+) violated", txt)
    err = re.search(r"^.*(?:type input error|Error|error):\s*(.*)$", txt, re.M)
    length = re.search(r"up to computation length (\d+)", txt)
    out = {"spec": a.spec, "rc": a.rc, "outcome": status or ("violation" if viol else "error" if a.rc else "unknown"),
           "detail": (viol.group(0) if viol else (err.group(0).strip() if err and a.rc else ""))[:300],
           "length": int(length.group(1)) if length else None, "exitcode": m.group(0) if m else None}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  {a.spec} (apalache): {out['outcome']} {out['detail']}")
    if out["outcome"] in ("violation", "error"):
        print(f"::error file={prop(a.spec)},title=Apalache {out['outcome']}::{esc(out['detail'] or out['exitcode'])}")
    return 0


def alloy(a):
    with open(a.receipt, encoding="utf-8") as fh:
        r = json.load(fh)
    cmds = []
    for name, c in r.get("commands", {}).items():
        found = bool(c.get("solution")) and any(s.get("instances") for s in c["solution"])
        expects = c.get("expects", -1)
        if c.get("type") == "check":
            bad = (found and expects != 1) or (not found and expects == 1)
            verdict = "counterexample" if found else "holds within scope"
        else:
            bad = (not found and expects != 0) or (found and expects == 0)
            verdict = "instance found" if found else "no instance (vacuous)"
        inst = ""
        if found:
            p = os.path.join(a.solutions, f"{name}-solution-0.md")
            if os.path.isfile(p):
                inst = "\n".join(open(p, encoding="utf-8", errors="ignore").read().splitlines()[:60])
        cmds.append({"name": name, "type": c.get("type"), "source": c.get("source"), "scope": c.get("overall"),
                     "expects": expects, "verdict": verdict, "failed": bad, "instance": inst})
    out = {"spec": a.spec, "commands": cmds}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    for c in cmds:
        print(f"  {a.spec} {c['type']} {c['name']}: {c['verdict']}" + (" (FAIL)" if c["failed"] else ""))
        if c["failed"]:
            print(f"::error file={prop(a.spec)},title=Alloy {c['verdict']}::{esc(c['source'])}")
    return 0


def trace_table(trace):
    rows, prev = [], {}
    for s in trace[:40]:
        diff = {k: v for k, v in s["vars"].items() if prev.get(k) != v}
        prev = {**prev, **s["vars"]}
        cells = "<br>".join(f"`{cell(k)} = {cell(v[:80]).replace('`', chr(39))}`" for k, v in diff.items()) or "(unchanged)"
        rows.append(f"| {s['n']} | {cell(s['action'])} | {cells} |")
    return ["| State | Action | Changed variables |", "|---|---|---|"] + rows


def brief(a):
    art = a.art
    unreadable = []

    def jload(path):
        """Present but unparseable -> None, recorded so the gate fails closed."""
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            unreadable.append(os.path.basename(path))
            return None

    def load(prefix):
        names = sorted(f for f in os.listdir(art) if f.startswith(prefix) and f.endswith(".json")) if os.path.isdir(art) else []
        return [x for x in (jload(os.path.join(art, f)) for f in names) if isinstance(x, dict)]
    tla, ap, al = load("tla-"), load("apalache-"), load("alloy-")
    stale = (jload(f"{art}/stale.json") or []) if os.path.isfile(f"{art}/stale.json") else []
    skipped = lines(f"{art}/skipped.txt")
    # listed for a run but no result: the check step did not finish
    want_tla = [x for x in lines(f"{art}/tla-specs.txt") if x not in skipped]
    no_result = sorted(set(x for x in want_tla if x not in {t.get("spec") for t in tla})
                       | set(x for x in lines(f"{art}/als-specs.txt") if x not in {x.get("spec") for x in al}))
    M = [MARKER, "## Verification brief (models)", ""]
    if not (tla or ap or al or no_result or lines(f"{art}/scope-error.txt")):
        M += ["No TLA+ or Alloy spec in scope.", ""]
    scope_errors = lines(f"{art}/scope-error.txt")
    if scope_errors:
        M += ["**Scope error:** " + "; ".join(cell(e) for e in scope_errors), ""]
    if no_result:
        M += ["**No result** for " + ", ".join(f"`{cell(x)}`" for x in no_result) + ": the check step did not finish.", ""]
    if tla:
        M += ["### TLA+ (TLC)", "", "| Spec | Result | Distinct states |", "|---|---|---|"]
        M += [f"| `{cell(t['spec'])}` | " + ("**time out**" if t["timeout"] else f"**{t['kind']}: {cell(t['violation'])}**" if t["kind"] else "invariants hold")
              + f" | {t['distinct'] if t['distinct'] is not None else '-'} |" for t in tla]
        M += [""]
        for t in tla:
            if t["trace"]:
                M += [f"<details><summary>Counterexample for <code>{html.escape(str(t['violation']))}</code> in <code>{html.escape(t['spec'])}</code> ({len(t['trace'])} states)</summary>", ""]
                M += trace_table(t["trace"]) + ["", "</details>", ""]
    if ap:
        M += ["### TLA+ (Apalache)", "", "| Spec | Outcome | Detail |", "|---|---|---|"]
        M += [f"| `{cell(x['spec'])}` | {x['outcome']}" + (f" (length {x['length']})" if x["length"] else "") + f" | {cell(x['detail'][:140])} |" for x in ap]
        M += [""]
    if al:
        M += ["### Alloy", "", "| Spec | Command | Scope | Result |", "|---|---|---|---|"]
        M += [f"| `{cell(x['spec'])}` | `{cell(c['source'])}` | {cell(c['scope'])} | " + (f"**{c['verdict']}**" if c["failed"] else c["verdict"]) + " |"
              for x in al for c in x["commands"]]
        M += [""]
        for x in al:
            for c in x["commands"]:
                if c["failed"] and c["instance"]:
                    M += [f"<details><summary>{c['verdict']}: <code>{html.escape(c['name'])}</code></summary>", "", "````text", c["instance"].replace("````", "``\u200b``"), "````", "", "</details>", ""]
    if skipped:
        M += ["Skipped (no sibling `.cfg`): " + ", ".join(f"`{cell(x)}`" for x in skipped), ""]
    if stale:
        M += ["> **Model drift review.** Code a model covers changed but the model did not: "
              + "; ".join(f"`{s['model']}` covers {', '.join(f'`{c}`' for c in s['code'][:3])}" for s in stale)
              + ". Confirm the model still describes the implementation, or update it in this PR.", ""]
    M += ["> TLC and Alloy check the model within its bounds, not the implementation. A model that holds says the "
          "design is right; the review checklist in docs/verification.md says whether the code follows it.", "",
          "Rungs and verdicts: docs/verification.md."]
    with open(f"{art}/verify-brief.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(M) + "\n")
    fail, warn = [], []
    for t in tla:
        if t["timeout"]:
            fail.append(f"TLC did not finish {t['spec']} within the time limit")
        elif t["kind"]:
            fail.append(f"TLC {t['kind']} in {t['spec']}: {t['violation']}")
    for x in ap:
        if x["outcome"] in ("violation", "error"):
            fail.append(f"Apalache {x['outcome']} in {x['spec']}")
    for x in al:
        for c in x["commands"]:
            if c["failed"]:
                fail.append(f"Alloy {c['verdict']} in {x['spec']}: {c['source']}")
    for e in lines(f"{art}/scope-error.txt"):
        fail.append(f"scope: {e}")
    if no_result:
        fail.append(f"no result for {', '.join(no_result)}: the check step did not finish")
    if unreadable:
        fail.append(f"unreadable artefact(s) {', '.join(sorted(unreadable))}: a result that does not parse cannot pass")
    if skipped:
        warn.append(f"{len(skipped)} .tla spec(s) with no sibling .cfg, not checked: {', '.join(skipped)}")
    if stale:
        warn.append(f"{len(stale)} model(s) whose covered code changed without them")
    tla_bad = any(t.get("kind") or t.get("timeout") for t in tla) or any(x.endswith(".tla") for x in no_result)
    al_bad = any(c.get("failed") for x in al for c in x.get("commands", [])) or any(x.endswith(".als") for x in no_result)
    summary = {"tla": None if not (tla or tla_bad) else int(tla_bad),
               "apalache": None if not ap else int(any(x["outcome"] in ("violation", "error") for x in ap)),
               "alloy": None if not (al or al_bad) else int(al_bad),
               "strict": True, "tool": "models"}
    with open(f"{art}/summary.json", "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    # the workflow posts the brief first and gates on gate.json last
    with open(f"{art}/gate.json", "w") as fh:
        json.dump({"tier": "standard", "fail": fail, "warn": warn}, fh, indent=2)
        fh.write("\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"tla={'' if summary['tla'] is None else summary['tla']}\nalloy={'' if summary['alloy'] is None else summary['alloy']}\n"
                     f"blocking={len(fail)}\n")
    for w in warn:
        print(f"  warn: {w}")
        print(f"::warning title=verify-models::{esc(w)}")
    for f in fail:
        print(f"  FAIL: {f}")
    print(f"\n{len(fail)} blocking, {len(warn)} advisory")
    return 1 if (a.gate and fail) else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("select"); s.add_argument("--specs-dir", required=True); s.add_argument("--changed", default="")
    s.add_argument("--map", default=""); s.add_argument("--output", required=True); s.add_argument("--stale-output", default="")
    for name in ("tlc", "apalache"):
        p = sub.add_parser(name); p.add_argument("--log", required=True); p.add_argument("--spec", required=True)
        p.add_argument("--rc", type=int, required=True); p.add_argument("--output", required=True)
    p = sub.add_parser("alloy"); p.add_argument("--receipt", required=True); p.add_argument("--spec", required=True)
    p.add_argument("--solutions", required=True); p.add_argument("--output", required=True)
    b = sub.add_parser("brief"); b.add_argument("--art", required=True); b.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    return {"select": select, "tlc": tlc, "apalache": apalache, "alloy": alloy, "brief": brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
