#!/usr/bin/env python3
"""Dafny verification report and compiled-output drift check (issue #128).

Usage:
  dafny.py report --log dafny.txt --rc N --output dafny.json
  dafny.py drift  --generated DIR --committed DIR --target py|go|js --output drift.json
  dafny.py brief  --art DIR [--gate] [--expect-verify]

report: parses `dafny verify` output ("<file>(<line>,<col>): Error: <msg>"
and the "Dafny program verifier finished with N verified, M errors, K time
outs" line), prints one ::error annotation per failure and writes dafny.json.
drift: compares the freshly translated tree with the committed directory;
files the translation produces must exist and match byte for byte, files
only in the committed directory (go.mod, consumer tests, package.json) are
allowed unless they look generated (a Dafny "compiled into" header, or the
Python translation's `import _dafny as _dafny` / `# Module:` preamble): such
a file is stale output of a module the source no longer has, and blocks;
*.dtr translation records and __pycache__ are ignored.
brief: writes verify-brief.md (first line the <!-- verify-dafny --> marker
the report job finds its comment by), summary.json (only the fields this
workflow owns per policies/verification/summary.schema.json: dafny,
dafny_timeouts, dafny_drift, strict, tool "dafny") and gate.json (tier, fail,
warn), and gates on a failed verification or any drift. An artefact that
exists but does not parse blocks instead of reading as "not run". Stdlib only.
"""

import argparse
import filecmp
import json
import os
import re
import sys
import tempfile

ERR = re.compile(r"^(?P<file>[^(\n]+)\((?P<line>\d+),(?P<col>\d+)\): Error: (?P<msg>.*)$")
FIN = re.compile(r"finished with (?P<v>\d+) verified, (?P<e>\d+) errors?(?:, (?P<t>\d+) time outs?)?")
IGNORE = ("__pycache__",)
GENERATED = re.compile(r"Dafny (program|module) .* compiled into|^import _dafny as _dafny$|^# Module: ", re.M)
MARKER = "<!-- verify-dafny -->"


def esc(text):
    """Workflow-command data: one line, so a message cannot start a command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(text):
    """A markdown table cell: '|' would end it."""
    return text.replace("|", "\\|")


def prop(text):
    """Workflow-command property value (file=...): also escape ':' and ','."""
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def report(a):
    fails, verified, errors, timeouts = [], 0, 0, 0
    with open(_contained(a.log), encoding="utf-8", errors="ignore") as fh:
        for l in fh:
            l = l.rstrip()
            m = ERR.match(l)
            if m:
                d = m.groupdict()
                d["line"], d["col"] = int(d["line"]), int(d["col"])
                d["kind"] = "timeout" if "timed out" in d["msg"] else "error"
                fails.append(d)
                print(f"::error file={prop(d['file'])},line={d['line']},col={d['col']},title=dafny {d['kind']}::{esc(d['msg'][:300])}")
            m = FIN.search(l)
            if m:
                verified += int(m.group("v")); errors += int(m.group("e")); timeouts += int(m.group("t") or 0)
    out = {"rc": a.rc, "verified": verified, "errors": errors, "timeouts": timeouts, "failures": fails}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  dafny verify rc={a.rc}: {verified} verified, {errors} error(s), {timeouts} time out(s)")
    return 0


def walk(root):
    out = set()
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in IGNORE]
        for f in files:
            if not f.endswith(".dtr"):
                out.add(os.path.relpath(os.path.join(d, f), root))
    return out


def looks_generated(path):
    try:
        with open(_contained(path), encoding="utf-8", errors="ignore") as fh:
            head = "".join(fh.readline() for _ in range(20))
    except (OSError, SystemExit):  # a committed symlink out of the tree is not generated code
        return False
    return bool(GENERATED.search(head))


def drift(a):
    if not os.path.isdir(a.generated) or not walk(a.generated):
        # the translation wrote nowhere the step looks: never read that as "no drift"
        print(f"::error title=dafny drift ({a.target})::translation produced no files in {esc(a.generated)}")
        sys.exit(2)
    gen, com = walk(a.generated), walk(a.committed) if os.path.isdir(a.committed) else set()
    missing = sorted(gen - com)
    stale = sorted(f for f in com - gen if looks_generated(os.path.join(a.committed, f)))
    changed = sorted(f for f in gen & com
                     if not filecmp.cmp(os.path.join(a.generated, f), os.path.join(a.committed, f), shallow=False))
    out = {"target": a.target, "committed": a.committed, "generated_files": len(gen), "missing": missing, "changed": changed,
           "stale": stale}
    with open(_contained(a.output), "w") as fh:
        json.dump(out, fh, indent=1)
    for f in missing + changed:
        print(f"::error file={prop(os.path.join(a.committed, f))},title=dafny drift ({a.target})::compiled output out of date; re-run the translation and commit")
    for f in stale:
        print(f"::error file={prop(os.path.join(a.committed, f))},title=dafny drift ({a.target})::generated file the source no longer produces; delete it")
    print(f"  {a.target}: {len(gen)} generated file(s), {len(missing)} missing, {len(changed)} different, {len(stale)} stale in {a.committed}")
    return 0


def brief(a):
    art = a.art
    unreadable = []

    def jload(path):
        """Missing -> None (the step did not run). Present but unparseable -> None, recorded so the gate fails closed."""
        try:
            with open(_contained(path, art), encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            unreadable.append(os.path.basename(path))
            return None

    d = jload(f"{art}/dafny.json")
    drifts = [x for x in (jload(os.path.join(art, f)) for f in sorted(os.listdir(art))
                          if f.startswith("drift-") and f.endswith(".json")) if x is not None]
    M = [MARKER, "## Verification brief (Dafny)", ""]
    if d is None:
        M += ["_Verification not run._", ""]
    else:
        M += [f"`dafny verify`: {d['verified']} verified, {d['errors']} error(s), {d['timeouts']} time out(s)"
              + (" (proven)" if d["rc"] == 0 else " (**failed**)"), ""]
        if d["failures"]:
            M += ["| Where | Kind | Message |", "|---|---|---|"]
            M += [f"| `{x['file']}:{x['line']}` | {x['kind']} | {cell(x['msg'][:140])} |" for x in d["failures"][:20]]
            M += ["", "> A time out is not a counterexample: the solver gave up. Split the proof with a lemma "
                  "(docs/verification.md, \"SMT timeouts\") before raising the limit.", ""]
    if drifts:
        M += ["| Target | Committed | Generated files | Missing | Different | Stale |", "|---|---|---|---|---|---|"]
        M += [f"| {x['target']} | `{x['committed']}` | {x['generated_files']} | {len(x['missing'])} | {len(x['changed'])} | {len(x.get('stale', []))} |"
              for x in drifts]
        if any(x["missing"] or x["changed"] or x.get("stale") for x in drifts):
            M += ["", "> The committed compiled code does not match the Dafny source. Run the translation "
                  "below (or copy `generated/<target>` from the artefact) and commit the output.", ""]
            try:
                with open(_contained(f"{art}/commands.txt", art), encoding="utf-8") as fh:
                    M += ["```", *[l.rstrip() for l in fh if l.strip()], "```", ""]
            except FileNotFoundError:
                pass
        M += [""]
    M += ["> Dafny results are proofs of the Dafny source, not of hand-written code in the target languages.", "",
          "Rungs and verdicts: docs/verification.md."]
    with open(_contained(f"{art}/verify-brief.md", art), "w", encoding="utf-8") as fh:
        fh.write("\n".join(M) + "\n")
    fail = []
    if d is not None and d["rc"] == 124:
        fail.append(f"dafny verify did not finish within verify-timeout ({d['verified']} verified, {d['errors']} error(s), "
                    f"{d['timeouts']} time out(s) before it stopped)")
    elif d is not None and d["rc"] != 0:
        fail.append(f"Dafny verification failed: {d['errors']} error(s), {d['timeouts']} time out(s)")
    for x in drifts:
        if x["missing"] or x["changed"] or x.get("stale"):
            fail.append(f"{x['target']} compiled output in {x['committed']} is out of date ({len(x['missing'])} missing, "
                        f"{len(x['changed'])} different, {len(x.get('stale', []))} stale)")
    try:
        with open(_contained(f"{art}/build-error.txt", art), encoding="utf-8") as fh:
            fail += [f"translation did not finish: {l.strip()}" for l in fh if l.strip()]
    except FileNotFoundError:
        pass
    if a.expect_verify and d is None and not os.path.exists(f"{art}/verify-skipped"):
        fail.append("dafny verify did not finish (no dafny.json); see the verify step log")
    if unreadable:
        fail.append(f"unreadable artefact(s) {', '.join(unreadable)}: a step crashed mid-write")
    # only the fields this workflow owns: counterexamples, unverified and
    # bare_high_risk belong to verify-python
    drift_n = sum(len(x["missing"]) + len(x["changed"]) + len(x.get("stale", [])) for x in drifts)
    summary = {"dafny": None if d is None else d["rc"], "dafny_timeouts": None if d is None else d["timeouts"],
               "dafny_drift": drift_n if drifts else None, "strict": True, "tool": "dafny"}
    with open(_contained(f"{art}/summary.json", art), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    # the workflow posts the brief first and gates on gate.json last
    with open(_contained(f"{art}/gate.json", art), "w") as fh:
        json.dump({"tier": "standard", "fail": fail, "warn": []}, fh, indent=2)
        fh.write("\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"dafny={'' if d is None else d['rc']}\ndrift={drift_n}\nblocking={len(fail)}\n")
    for f in fail:
        print(f"  FAIL: {f}")
        print(f"::error title=verify-dafny::{esc(f)}")
    print(f"\n{len(fail)} blocking")
    return 1 if (a.gate and fail) else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report"); r.add_argument("--log", required=True); r.add_argument("--rc", type=int, required=True); r.add_argument("--output", required=True)
    d = sub.add_parser("drift"); d.add_argument("--generated", required=True); d.add_argument("--committed", required=True)
    d.add_argument("--target", required=True); d.add_argument("--output", required=True)
    b = sub.add_parser("brief"); b.add_argument("--art", required=True); b.add_argument("--gate", action="store_true")
    b.add_argument("--expect-verify", action="store_true", help="verify ran (mode verify or both): a missing dafny.json blocks")
    a = ap.parse_args()
    return {"report": report, "drift": drift, "brief": brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
