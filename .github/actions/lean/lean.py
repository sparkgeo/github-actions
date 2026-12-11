#!/usr/bin/env python3
"""Lean build and Kani report, brief and gate (issue #131).

Usage:
  lean.py lean  --log build.txt --rc N --root PREFIX --output lean.json
  lean.py kani  --log kani.txt --rc N --crate DIR [--harnesses kani-harnesses.json] --output kani-<crate>.json
  lean.py harnesses --pairs kani-files.bin [--prefix sub/] --output kani-harnesses.json
  lean.py brief --art DIR [--gate]

lean: parses `lake build --wfail` output ("error: <file>:<line>:<col>: msg",
"warning: <file>:<line>:<col>: declaration uses 'sorry'"); with --wfail a
sorry fails the build, and it is reported as its own kind so the brief can
say "unfinished proof" rather than "error". Annotations point into the
repository (--root is the project's path from the repository root).
kani: parses `cargo kani` output ("Checking harness <name>...",
"VERIFICATION:- SUCCESSFUL|FAILED", "Complete - N successfully verified
harnesses, M failures, T total"). With --harnesses, every harness found in
the crate's source before the build must report a verdict, or it counts as a
failure: build scripts and proc macros are PR code and must not be able to
hide a harness (a cfg flag) and still pass.
harnesses: the expected harness names per crate, read from the source by
`#[kani::proof]` / `#[kani::proof_for_contract(..)]` before anything builds;
--pairs holds NUL-separated crate directory and file pairs.
brief: writes verify-brief.md (first line <!-- verify-lean -->), gate.json
({tier, fail, warn}) and summary.json (only the fields it owns: `lean` and
`kani`, success | failure | null as in policies/verification/summary.schema.json,
plus strict and tool "lean"), and gates on a failed build, a failed harness,
or a project or crate with no result. `--part lean|kani` writes that tool's
section only, without the marker and header: verify-lean.yml runs Lean and
Kani in separate jobs and its report job joins the two. Stdlib only.
"""

import argparse
import json
import os
import re
import sys
import tempfile

# Lake prints "error: <file>:<l>:<c>: msg"; Lean itself prints "<file>:<l>:<c>: error: msg"
MSG = re.compile(r"^(?P<level>error|warning): (?P<file>[^:\n]+\.lean):(?P<line>\d+):(?P<col>\d+): (?P<msg>.*)$")
MSG2 = re.compile(r"^(?P<file>[^:\n]+\.lean):(?P<line>\d+):(?P<col>\d+): (?P<level>error|warning): (?P<msg>.*)$")
# file-level messages carry no position, e.g. "warning: Tiles/Column.lean: imports `Mathlib` ..."
MSG3 = re.compile(r"^(?P<level>error|warning): (?P<file>[^:\n]+\.lean): (?P<msg>.*)$")
MARKER = "<!-- verify-lean -->"
HARNESS = re.compile(r"#\[\s*kani::proof(?:_for_contract\s*\([^\]]*\))?\s*\](?:\s*#\[[^\]]*\])*\s*"
                     r"(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*fn\s+([A-Za-z_]\w*)")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def esc(text):
    """Workflow-command data: %, CR and LF would end or forge the command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    """Workflow-command property value (file=...): also escape ':' and ','."""
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def cell(text):
    """A markdown table cell or code span: '|' would end the cell, a backtick the span."""
    return str(text).replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def lines(p):
    try:
        with open(_contained(p), encoding="utf-8") as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []


def lean(a):
    issues = []
    with open(_contained(a.log), encoding="utf-8", errors="ignore") as fh:
        log = fh.read()
    for l in log.splitlines():
        m = MSG.match(l.strip()) or MSG2.match(l.strip()) or MSG3.match(l.strip())
        if not m:
            continue
        d = dict(m.groupdict())
        d.setdefault("line", "1"); d.setdefault("col", "1")
        kind = "sorry" if "declaration uses `sorry`" in d["msg"] or "declaration uses 'sorry'" in d["msg"] else d["level"]
        f = os.path.join(a.root, d["file"]) if a.root else d["file"]
        issues.append({"file": f, "line": int(d["line"]), "col": int(d["col"]), "kind": kind, "message": d["msg"][:300]})
        if kind != "warning":
            title = "unfinished proof (sorry)" if kind == "sorry" else "Lean error"
            print(f"::error file={prop(f)},line={d['line']},col={d['col']},title={title}::{esc(d['msg'][:300])}")
    if a.rc != 0 and any(i["kind"] == "warning" for i in issues):
        # --wfail: every warning fails the build, beside a sorry or an error too
        for i in issues:
            if i["kind"] == "warning":
                i["kind"] = "error"
                i["message"] = "warning (fails under --wfail): " + i["message"]
                print(f"::error file={prop(i['file'])},line={i['line']},col={i['col']},title=Lean warning under --wfail::{esc(i['message'][:300])}")
    if a.rc != 0 and not any(i["kind"] in ("error", "sorry") for i in issues):
        issues.append({"file": a.root or ".", "line": 1, "col": 1, "kind": "error",
                       "message": f"lake build exited {a.rc} without a located error (see lake-build.txt)"})
        print(f"::error title=Lean error::lake build exited {a.rc} without a located error (see the build log)")
    out = {"rc": a.rc, "outcome": "success" if a.rc == 0 else "failure", "issues": issues}
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  lake build --wfail rc={a.rc}: {sum(1 for i in issues if i['kind'] == 'error')} error(s), "
          f"{sum(1 for i in issues if i['kind'] == 'sorry')} sorry, {sum(1 for i in issues if i['kind'] == 'warning')} warning(s)")
    return 0


def crate_name(d, prefix):
    """A crate directory as kani-wanted.txt names it: repository path, no trailing "/."."""
    return (prefix.rstrip("/") or ".") if d == "." else prefix + d


def harnesses(a):
    with open(_contained(a.pairs), "rb") as fh:
        parts = fh.read().decode("utf-8", "surrogateescape").split("\0")
    out = {}
    for d, f in zip(parts[0::2], parts[1::2]):
        try:
            with open(_contained(f), encoding="utf-8", errors="ignore") as fh:
                src = "\n".join(l for l in fh.read().splitlines() if not l.lstrip().startswith("//"))
        except OSError:
            continue
        names = out.setdefault(crate_name(d, a.prefix), [])
        names += [n for n in HARNESS.findall(src) if n not in names]
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"  {sum(len(v) for v in out.values())} kani::proof harness(es) in {len(out)} crate(s)")
    return 0


def kani(a):
    with open(_contained(a.log), encoding="utf-8", errors="ignore") as fh:
        txt = fh.read()
    harnesses, cur = [], None
    for l in txt.splitlines():
        m = re.match(r"^Checking harness (\S+)\.\.\.", l)
        if m:
            cur = {"name": m.group(1), "result": None}
            harnesses.append(cur)
        m = re.search(r"VERIFICATION:- (SUCCESSFUL|FAILED)", l)
        if m and cur is not None:
            cur["result"] = m.group(1).lower()
    m = re.search(r"Complete - (\d+) successfully verified harnesses?, (\d+) failures?, (\d+) total", txt)
    failed_checks = re.findall(r"^Check \d+: (.+)\n\s+- Status: FAILURE\n\s+- Description: \"([^\"]*)\"", txt, re.M)
    out = {"crate": a.crate, "rc": a.rc, "harnesses": harnesses,
           "verified": int(m.group(1)) if m else sum(1 for h in harnesses if h["result"] == "successful"),
           "failures": int(m.group(2)) if m else sum(1 for h in harnesses if h["result"] == "failed"),
           "failed_checks": [{"check": c, "description": d} for c, d in failed_checks][:20]}
    expected = []
    if a.harnesses:
        with open(_contained(a.harnesses), encoding="utf-8") as fh:
            expected = json.load(fh).get(a.crate, [])
    # a harness counts as run only with a verdict; names in the log are module paths
    ran = [h["name"] for h in harnesses if h["result"]]
    for e in expected:
        if not any(n == e or n.endswith("::" + e) for n in ran):
            out["failures"] += 1
            out["failed_checks"].append({"check": e, "description": "harness did not run: #[kani::proof] is in the source but the Kani log has no verdict for it"})
    if a.rc != 0 and not out["failures"]:
        out["failures"] = 1
        out["failed_checks"].append({"check": "cargo kani", "description": f"exited {a.rc} without a harness result (build or setup error)"})
    elif a.rc == 0 and out["verified"] + out["failures"] == 0:
        # the crate was selected for a kani::proof, so zero harnesses run is not a pass
        out["failures"] = 1
        out["failed_checks"].append({"check": "cargo kani", "description": "no harness ran, but this crate has a kani::proof "
                                     "(plain cargo kani does not build #[cfg(test)] modules or tests/)"})
    elif out["failures"] and not out["failed_checks"]:
        out["failed_checks"].append({"check": "cargo kani", "description": f"{out['failures']} harness(es) failed; see the Kani log"})
    with open(a.output, "w") as fh:
        json.dump(out, fh, indent=1)
    for c in out["failed_checks"]:
        print(f"::error file={prop(a.crate + '/Cargo.toml')},title=Kani failure::{esc(c['check'] + ': ' + c['description'])}")
    print(f"  {a.crate}: {out['verified']} harness(es) verified, {out['failures']} failure(s)")
    return 0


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

    want_lean, want_kani = a.part in ("all", "lean"), a.part in ("all", "kani")
    names = sorted(os.listdir(art)) if os.path.isdir(art) else []
    ln = None
    if want_lean and os.path.isfile(f"{art}/lean.json"):
        ln = jload(f"{art}/lean.json")
        ln = ln if isinstance(ln, dict) else None
    ks = [k for k in (jload(os.path.join(art, f)) for f in names if want_kani and f.startswith("kani-") and f.endswith(".json") and f != "kani-harnesses.json")
          if isinstance(k, dict)]
    fail, warn = [], []
    # project.txt and kani-wanted.txt say what must have a result: a build or
    # a crate with none means a step broke, so it blocks instead of reading as
    # "nothing in scope"
    if want_lean and lines(f"{art}/project.txt") and ln is None and "lean.json" not in unreadable:
        fail.append(f"no Lean result for {lines(f'{art}/project.txt')[0]}: the build step did not finish")
    missing = [c for c in (lines(f"{art}/kani-wanted.txt") if want_kani else []) if c not in {k.get("crate") for k in ks}]
    if missing:
        fail.append(f"no Kani result for {', '.join(missing)}: the check step did not finish")
    if ln is not None and ln.get("outcome") != "success":
        fail.append("Lean build failed or a proof is unfinished (sorry)")
    if any(k.get("failures") for k in ks):
        fail.append("Kani found a reachable panic or failed harness")
    if unreadable:
        fail.append(f"unreadable artefact(s) {', '.join(sorted(unreadable))}: a result that does not parse cannot pass")

    M = []
    if ln is not None:
        issues = ln.get("issues", [])
        sorries = [i for i in issues if i["kind"] == "sorry"]
        errors = [i for i in issues if i["kind"] == "error"]
        M += ["### Lean 4", "", "`lake build --wfail`: " + ("proven" if ln.get("outcome") == "success" else "**failed**")
              + f" ({len(errors)} error(s), {len(sorries)} unfinished proof(s))", ""]
        if errors or sorries:
            M += ["| Where | Kind | Message |", "|---|---|---|"]
            M += [f"| `{cell(i['file'])}:{i['line']}` | {'sorry' if i['kind'] == 'sorry' else 'error'} | {cell(i['message'][:140])} |"
                  for i in (errors + sorries)[:25]]
            if len(errors + sorries) > 25:
                M += [f"| ... | | {len(errors + sorries) - 25} more in the build log (artefact) |"]
            M += [""]
        M += ["> The kernel checked the proofs; a reviewer checks the statements. Each theorem a PR adds or changes "
              "must say what its acceptance criterion says (docs/verification.md, statement review).", ""]
    if ks:
        M += ["### Kani", "", "| Crate | Verified | Failures |", "|---|---|---|"]
        M += [f"| `{cell(k['crate'])}` | {k['verified']} | " + (f"**{k['failures']}**" if k["failures"] else "0") + " |" for k in ks]
        M += [""]
        fc = [(k["crate"], c) for k in ks for c in k.get("failed_checks", [])]
        if fc:
            M += ["| Crate | Check | Description |", "|---|---|---|"]
            M += [f"| `{cell(cr)}` | `{cell(c['check'])}` | {cell(c['description'][:140])} |" for cr, c in fc[:20]]
            M += ["", "> A failed Kani check is a reachable panic, overflow or failed assertion within the harness bounds.", ""]
    if fail and not (ln is not None or ks):
        M += ["**Blocking:** " + "; ".join(cell(f) for f in fail), ""]
    if a.part == "all":
        M = [MARKER, "## Verification brief (Lean, Kani)", ""] + (M or ["No Lean project and no `kani::proof` harness in scope.", ""]) \
            + ["Rungs and verdicts: docs/verification.md."]
    with open(f"{art}/verify-brief.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(M) + ("\n" if M else ""))

    kani_bad = any(k.get("failures") for k in ks) or bool(missing)
    lean_out = "failure" if (ln is not None and ln.get("outcome") != "success") or (want_lean and lines(f"{art}/project.txt") and ln is None) \
        else ("success" if ln is not None else None)
    kani_out = "failure" if kani_bad else ("success" if ks else None)
    summary = {"strict": True, "tool": "lean"}
    if want_lean:
        summary["lean"] = lean_out
    if want_kani:
        summary["kani"] = kani_out
    with open(f"{art}/summary.json", "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    with open(f"{art}/gate.json", "w") as fh:
        json.dump({"tier": "standard", "fail": fail, "warn": warn}, fh, indent=2)
        fh.write("\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"lean={lean_out or ''}\nkani={kani_out or ''}\nblocking={len(fail)}\n")
    for f in fail:
        print(f"  FAIL: {f}")
    print(f"\n{len(fail)} blocking")
    return 1 if (a.gate and fail) else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lean"); p.add_argument("--log", required=True); p.add_argument("--rc", type=int, required=True)
    p.add_argument("--root", default=""); p.add_argument("--output", required=True)
    k = sub.add_parser("kani"); k.add_argument("--log", required=True); k.add_argument("--rc", type=int, required=True)
    k.add_argument("--crate", required=True); k.add_argument("--output", required=True); k.add_argument("--harnesses", default="")
    h = sub.add_parser("harnesses"); h.add_argument("--pairs", required=True); h.add_argument("--prefix", default="")
    h.add_argument("--output", required=True)
    b = sub.add_parser("brief"); b.add_argument("--art", required=True); b.add_argument("--gate", action="store_true")
    b.add_argument("--part", choices=("all", "lean", "kani"), default="all", help="one tool's section only (verify-lean.yml jobs)")
    a = ap.parse_args()
    return {"lean": lean, "kani": kani, "harnesses": harnesses, "brief": brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
