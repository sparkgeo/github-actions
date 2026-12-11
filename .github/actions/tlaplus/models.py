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
import tempfile

# -I leaves the script directory off sys.path; riskglobs.py is stdlib only, and
# using it keeps model globs matched exactly as verify-map matched them
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "verify-map"))
from riskglobs import glob_match  # noqa: E402


MARKER = "<!-- verify-models -->"


def esc(text):
    """Workflow-command data: one line, so a message cannot start a command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    """Workflow-command property value (file=...): also escape ':' and ','."""
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """A markdown table cell: '|' (TLA+ records use |->) would end it; a backtick
    from a PR-controlled path would close the code span around it (as verify-map's cell)."""
    return str(text).replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def lines(p):
    try:
        with open(_contained(p), encoding="utf-8", errors="ignore") as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []


def select(a):
    root = a.specs_dir.rstrip("/")
    if not os.path.isdir(root):
        # a wrong specs-dir would otherwise read as "nothing in scope" on every PR
        print(f"::error title=verify-models::specs-dir {root}/ does not exist")
        return 2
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
        with open(_contained(a.map), encoding="utf-8") as fh:
            stale = json.load(fh).get("stale_models", [])
    if not a.changed:
        chosen = every
    else:
        changed = set(lines(a.changed))
        inside = [c for c in changed if c.endswith((".tla", ".als")) and os.path.normpath(c).startswith(root + "/")]
        for c in sorted(changed - set(inside)):
            if c.endswith((".tla", ".als")):
                print(f"::warning title=verify-models::{esc(c)} changed but is outside specs-dir {esc(root)}/, so it is not checked")
        # a changed module that is not a root spec (no .cfg: an EXTENDS/INSTANCE or
        # `open` target) can break any spec, so check them all; list it too, so the
        # tlaplus composite reports it as skipped
        helpers = sorted(os.path.normpath(c) for c in inside if os.path.normpath(c) not in every)
        chosen = []
        for p in every:
            sib = p[:-4] + ".cfg" if p.endswith(".tla") else None
            hit = p in changed or (sib in changed) or any(p.endswith("/" + c) or c.endswith("/" + p) for c in changed)
            hit = hit or any(glob_match(p, s["model"]) or p.endswith("/" + s["model"]) for s in stale)
            if hit or helpers:
                chosen.append(p)
        if helpers:
            print(f"  changed module(s) with no .cfg: {', '.join(helpers)}; checking every spec")
            chosen = sorted(set(chosen) | {h for h in helpers if h.endswith(".tla") and os.path.isfile(h)})
    with open(a.output, "w") as fh:
        fh.write("".join(c + "\n" for c in chosen))
    if a.stale_output:
        with open(a.stale_output, "w") as fh:
            json.dump(stale, fh, indent=1)
    print(f"  {len(chosen)} of {len(every)} spec(s) selected; {len(stale)} model(s) whose covered code changed")
    return 0


STATE = re.compile(r"^State (\d+): <(.*?)>\s*$")
# A PR's spec decides how much TLC prints: the log is read line by line and
# the trace kept is bounded (the action also caps the bytes it captures).
MAX_STATES, MAX_VARS, MAX_VALUE = 500, 200, 2000


def setvar(cur, k, v):
    if k in cur["vars"] or len(cur["vars"]) < MAX_VARS:
        cur["vars"][k] = v[:MAX_VALUE]


def tlc(a):
    out = {"spec": a.spec, "rc": a.rc, "violation": None, "kind": None, "trace": [], "distinct": None, "generated": None,
           "completed": False, "timeout": a.rc == 124}
    cur, last = None, None
    in_trace = False
    fh = open(_contained(a.log), encoding="utf-8", errors="ignore")
    for l in (ln.rstrip("\r\n") for ln in fh):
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
            cur = {"n": int(m.group(1)), "action": act[:MAX_VALUE], "vars": {}}
            if len(out["trace"]) < MAX_STATES:
                out["trace"].append(cur)
            else:
                out["trace_dropped"] = out.get("trace_dropped", 0) + 1
            continue
        if in_trace and cur is not None and l.startswith("/\\ ") and " = " in l:
            k, v = l[3:].split(" = ", 1)
            last = k.strip()
            setvar(cur, last, v.strip())
            continue
        # a one-variable spec prints `x = 1`, with no conjunct prefix
        m1 = re.match(r"^([A-Za-z_][A-Za-z0-9_]*) = (.*)$", l) if in_trace and cur is not None else None
        if m1:
            last = m1.group(1)
            setvar(cur, last, m1.group(2).strip())
            continue
        # TLC wraps a long value onto indented continuation lines
        if in_trace and cur is not None and last in cur["vars"] and l.startswith(" ") and l.strip():
            setvar(cur, last, cur["vars"][last] + " " + l.strip())
            continue
        if in_trace and cur is not None and l.strip() == "" :
            continue
        if re.search(r"Back to state|Stuttering", l) and in_trace:
            out["trace"].append({"n": len(out["trace"]) + 1, "action": l.strip().strip("<>")[:MAX_VALUE], "vars": {}})
            continue
        m = re.search(r"(\d+) states generated, (\d+) distinct states found", l)
        if m:
            out["generated"], out["distinct"] = int(m.group(1)), int(m.group(2))
            in_trace = False
        if l.startswith("Model checking completed."):
            out["completed"] = True
        if out["kind"] is None and a.rc not in (0, 124) and l.startswith("Error:") and "behavior" not in l:
            out["kind"], out["violation"] = "error", l[len("Error:"):].strip()[:300]
    fh.close()
    if a.truncated:
        # the capture stopped at its byte limit: what followed is unknown, so it cannot pass
        out["kind"] = out["kind"] or "error"
        out["violation"] = out["violation"] or f"TLC output passed the {a.truncated}-byte capture limit; the run is not trusted"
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
    with open(_contained(a.log), encoding="utf-8", errors="ignore") as fh:
        txt = fh.read()
    if a.truncated:
        txt += f"\nerror: Apalache output passed the {a.truncated}-byte capture limit; the run is not trusted\n"
    m = re.search(r"EXITCODE: (\w+)(?: \((\d+)\))?", txt)
    status = "NoError" if "The outcome is: NoError" in txt else None
    viol = re.search(r"State \d+: (?:state invariant|action invariant|trace invariant) \d+ violated", txt) or re.search(r"(?:Invariant|invariant) (\S+) violated", txt)
    err = re.search(r"^.*(?:type input error|Error|error):\s*(.*)$", txt, re.M)
    length = re.search(r"up to computation length (\d+)", txt)
    # anything but an explicit NoError blocks: an exit 0 with no outcome line is not a pass
    out = {"spec": a.spec, "rc": a.rc, "outcome": status or ("violation" if viol else "error"),
           "detail": (viol.group(0) if viol else (err.group(0).strip() if err and a.rc else ""))[:300],
           "length": int(length.group(1)) if length else None, "exitcode": m.group(0) if m else None}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  {a.spec} (apalache): {out['outcome']} {out['detail']}")
    if out["outcome"] != "NoError":
        print(f"::error file={prop(a.spec)},title=Apalache {out['outcome']}::{esc(out['detail'] or out['exitcode'])}")
    return 0


def alloy(a):
    with open(_contained(a.receipt), encoding="utf-8") as fh:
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
                with open(_contained(p), encoding="utf-8", errors="ignore") as fh:
                    inst = "\n".join(fh.read().splitlines()[:60])
        cmds.append({"name": name, "type": c.get("type"), "source": c.get("source"), "scope": c.get("overall"),
                     "expects": expects, "verdict": verdict, "failed": bad, "instance": inst})
    if a.rc:
        # a receipt from a run that did not exit 0 (killed by timeout, a command
        # that errored) may be partial: the commands it lacks never ran
        cmds.append({"name": "(model)", "type": "check", "source": f"alloy exec exited {a.rc}", "scope": "-",
                     "expects": -1, "verdict": "error", "failed": True, "instance": ""})
    out = {"spec": a.spec, "commands": cmds}
    with open(_contained(a.output), "w") as fh:
        json.dump(out, fh, indent=1)
    for c in cmds:
        print(f"  {a.spec} {c['type']} {c['name']}: {c['verdict']}" + (" (FAIL)" if c["failed"] else ""))
        if c["failed"]:
            print(f"::error file={prop(a.spec)},title=Alloy {c['verdict']}::{esc(c['source'])}")
    return 0


def trace_table(trace, cap=40):
    """At most `cap` rows: the first state and the last cap-1, so the state that
    breaks the claim is always shown."""
    rows, prev = [], {}
    keep = set(range(len(trace))) if len(trace) <= cap else {0} | set(range(len(trace) - cap + 1, len(trace)))
    for i, s in enumerate(trace):
        diff = {k: v for k, v in s["vars"].items() if prev.get(k) != v}
        prev = {**prev, **s["vars"]}
        if i not in keep:
            if i == 1:
                rows.append(f"| ... | {len(trace) - cap} state(s) omitted (full trace in the artefact) | |")
            continue
        cells = "<br>".join(f"`{cell(k)} = {cell(v[:80]).replace('`', chr(39))}`" for k, v in diff.items()) or "(unchanged)"
        rows.append(f"| {s['n']} | {cell(s['action'])} | {cells} |")
    return ["| State | Action | Changed variables |", "|---|---|---|"] + rows


def brief(a):
    art = a.art
    unreadable = []

    def jload(path):
        """Present but unparseable -> None, recorded so the gate fails closed."""
        try:
            with open(_contained(path, art), encoding="utf-8") as fh:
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
    scope_errors = lines(f"{art}/scope-error.txt")
    selection_missing = a.expect_selection and not os.path.isfile(f"{art}/specs.txt")

    # What should have a result: the workflow's selection (specs.txt) and what
    # the composites listed. A spec with no result means a step did not finish
    # (a failed download, a crash), so it blocks instead of reading as "not in scope".
    wanted = set(lines(f"{art}/specs.txt")) | set(lines(f"{art}/tla-specs.txt")) | set(lines(f"{art}/als-specs.txt"))
    want_tla = sorted(x for x in wanted if x.endswith(".tla") and x not in skipped)
    want_als = sorted(x for x in wanted if x.endswith(".als"))
    want_ap = [x for x in lines(f"{art}/apalache-specs.txt") if x not in skipped]
    no_result = sorted(set(x for x in want_tla if x not in {t.get("spec") for t in tla})
                       | set(x for x in want_als if x not in {x.get("spec") for x in al}))
    no_apalache = sorted(x for x in want_ap if x not in {x.get("spec") for x in ap})

    # one verdict per result, used by the comment, gate.json and summary.json alike
    def tla_fail(t):
        return f"TLC did not finish {t['spec']} within the time limit" if t.get("timeout") else \
            f"TLC {t['kind']} in {t['spec']}: {t['violation']}" if t.get("kind") else None

    def ap_fail(x):
        return None if x.get("outcome") == "NoError" else f"Apalache {x.get('outcome')} in {x['spec']}"

    def al_fails(x):
        return [f"Alloy {c['verdict']} in {x['spec']}: {c['source']}" for c in x.get("commands", []) if c.get("failed")]

    fail, warn = [], []
    if selection_missing:
        fail.append("spec selection did not run (no specs.txt): nothing was checked")
    fail += [f"scope: {e}" for e in scope_errors]
    fail += [f for f in map(tla_fail, tla) if f]
    fail += [f for f in map(ap_fail, ap) if f]
    fail += [f for x in al for f in al_fails(x)]
    if no_result:
        fail.append(f"no result for {', '.join(no_result)}: the check step did not finish")
    if no_apalache:
        fail.append(f"no Apalache result for {', '.join(no_apalache)}: the check step did not finish")
    if unreadable:
        fail.append(f"unreadable artefact(s) {', '.join(sorted(unreadable))}: a result that does not parse cannot pass")
    if skipped:
        warn.append(f"{len(skipped)} .tla spec(s) with no sibling .cfg, not checked: {', '.join(skipped)}")
    if stale:
        warn.append(f"{len(stale)} model(s) whose covered code changed without them")

    tla_bad = any(map(tla_fail, tla)) or any(x.endswith(".tla") for x in no_result)
    ap_bad = any(map(ap_fail, ap)) or bool(no_apalache)
    al_bad = any(al_fails(x) for x in al) or any(x.endswith(".als") for x in no_result)

    M = [MARKER, "## Verification brief (models)", ""]
    details = []  # traces and instances: dropped first when the comment would be too long
    if not (tla or ap or al or no_result or no_apalache or scope_errors or selection_missing):
        M += ["No TLA+ or Alloy spec in scope.", ""]
    if selection_missing:
        M += ["**Spec selection did not run**: nothing was checked.", ""]
    if scope_errors:
        M += ["**Scope error:** " + "; ".join(cell(e) for e in scope_errors), ""]
    if no_result or no_apalache:
        M += ["**No result** for " + ", ".join(f"`{cell(x)}`" for x in no_result + no_apalache) + ": the check step did not finish.", ""]
    if tla:
        M += ["### TLA+ (TLC)", "", "| Spec | Result | Distinct states |", "|---|---|---|"]
        M += [f"| `{cell(t['spec'])}` | " + ("**time out**" if t["timeout"] else f"**{t['kind']}: {cell(t['violation'])}**" if t["kind"] else "invariants hold")
              + f" | {t['distinct'] if t['distinct'] is not None else '-'} |" for t in tla]
        M += [""]
        for t in tla:
            if t["trace"]:
                details.append([f"<details><summary>Counterexample for <code>{html.escape(str(t['violation']))}</code> in <code>{html.escape(t['spec'])}</code> ({len(t['trace'])} states)</summary>", ""]
                               + trace_table(t["trace"]) + ["", "</details>", ""])
    if ap:
        M += ["### TLA+ (Apalache)", "", "| Spec | Outcome | Detail |", "|---|---|---|"]
        M += [f"| `{cell(x['spec'])}` | " + (x["outcome"] if not ap_fail(x) else f"**{x['outcome']}**") + (f" (length {x['length']})" if x["length"] else "")
              + f" | {cell(x['detail'][:140])} |" for x in ap]
        M += [""]
    if al:
        M += ["### Alloy", "", "| Spec | Command | Scope | Result |", "|---|---|---|---|"]
        M += [f"| `{cell(x['spec'])}` | `{cell(c['source'])}` | {cell(c['scope'] if c['scope'] is not None else '-')} | " + (f"**{c['verdict']}**" if c["failed"] else c["verdict"]) + " |"
              for x in al for c in x["commands"]]
        M += [""]
        for x in al:
            for c in x["commands"]:
                if c["failed"] and c["instance"]:
                    details.append([f"<details><summary>{c['verdict']}: <code>{html.escape(c['name'])}</code></summary>", "", "````text",
                                    c["instance"].replace("````", "``\u200b``"), "````", "", "</details>", ""])
    if skipped:
        M += ["Skipped (no sibling `.cfg`): " + ", ".join(f"`{cell(x)}`" for x in skipped), ""]
    if stale:
        M += ["> **Model drift review.** Code a model covers changed but the model did not: "
              + "; ".join(f"`{cell(s['model'])}` covers {', '.join(f'`{cell(c)}`' for c in s['code'][:3])}" for s in stale)
              + ". Confirm the model still describes the implementation, or update it in this PR.", ""]
    tail = ["> TLC and Alloy check the model within its bounds, not the implementation. A model that holds says the "
            "design is right; the review checklist in docs/verification.md says whether the code follows it.", "",
            "Rungs and verdicts: docs/verification.md."]
    # GitHub rejects comments over 65,536 characters: keep the tables, drop details that do not fit
    budget, out, dropped = 60000 - len("\n".join(M + tail)), [], 0
    for d in details:
        text = "\n".join(d)
        if len(text) + 1 <= budget:
            out += d
            budget -= len(text) + 1
        else:
            dropped += 1
    if dropped:
        out += [f"{dropped} trace(s) or instance(s) left out to fit GitHub's comment limit: see the job artefact.", ""]
    with open(f"{art}/verify-brief.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(M + out + tail) + "\n")

    summary = {"tla": None if not (tla or tla_bad) else int(tla_bad),
               "apalache": None if not (ap or ap_bad) else int(ap_bad),
               "alloy": None if not (al or al_bad) else int(al_bad),
               "strict": True, "tool": "models"}
    with open(_contained(f"{art}/summary.json", art), "w") as fh:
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
        p.add_argument("--truncated", type=int, default=0, help="the capture limit in bytes, when the log reached it")
    p = sub.add_parser("alloy"); p.add_argument("--receipt", required=True); p.add_argument("--spec", required=True)
    p.add_argument("--solutions", required=True); p.add_argument("--output", required=True)
    p.add_argument("--rc", type=int, default=0, help="alloy exec exit code; non-zero adds an error row")
    b = sub.add_parser("brief"); b.add_argument("--art", required=True); b.add_argument("--gate", action="store_true")
    b.add_argument("--expect-selection", action="store_true", help="the workflow ran Select specs: a missing specs.txt blocks")
    a = ap.parse_args()
    return {"select": select, "tlc": tlc, "apalache": apalache, "alloy": alloy, "brief": brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
