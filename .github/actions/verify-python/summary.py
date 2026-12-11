#!/usr/bin/env python3
"""Build the Python verification brief, the partial summary.json and gate on
it (verify-brief.yml steps "Build the verification brief" and "Gate", issue
#125; the mutation section follows review-brief.yml job "mutation").

Usage: summary.py --art DIR [--tier baseline|standard] [--strict] [--per-condition 45]
                  [--mutation-threshold 0] [--gate]

Reads from DIR: census.json, crosshair.json, crosshair.err, diffbehavior.json,
mutmut-targets.txt, mutmut-results.txt (`mutmut results --all true`) and the
exit codes in status/ (mypy, properties, crosshair; a missing file means the
rung did not run), plus status/crosshair-errors and status/crosshair-timeouts
(one file per line) and status/mutmut-timeouts (a count). Writes
DIR/verify-brief.md, DIR/summary.json (only the fields this run owns per
policies/verification/summary.schema.json, tool "python") and DIR/gate.json
(tier, fail, warn). Blocking: a CrossHair counterexample; a file CrossHair
could not analyse (import error); mypy --strict or `pytest -m property`
failed; an uncontracted high-risk function with --strict or at tier standard;
a high-risk contract not confirmed at tier standard (opaque C-extension calls
excepted); a mutation score under a non-zero --mutation-threshold; a tool
output that exists but cannot be parsed. Everything else is advisory. With
--gate exits 1 on a blocking finding.
"""

import argparse
import fnmatch
import json
import os
import sys
import tempfile
from collections import Counter

MARKER = "<!-- verify-python -->"


def esc(text):
    """Workflow-command data: one line, so a file name cannot start a command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def code(text):
    """Tool or PR-derived text as one inline code span: no link, image, HTML or
    emphasis renders in the PR comment, and no '|' or newline breaks a table."""
    text = " ".join(str(text).split()).replace("`", "'").replace("|", "\\|")
    return f"`{text}`" if text else ""


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def table(head, rows):
    if not rows:
        return ""
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
                     + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


class Art:
    """Reads the rung outputs. A missing file means the rung did not run; a
    file that exists but does not parse is recorded and blocks (fail closed)."""

    def __init__(self, path):
        self.path, self.unreadable = path, []

    def json(self, name, default):
        p = os.path.join(self.path, name)
        if not os.path.exists(p):
            return default
        try:
            with open(_contained(p, self.path), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            self.unreadable.append(name)
            return default

    def lines(self, name):
        try:
            with open(_contained(os.path.join(self.path, name), self.path), encoding="utf-8", errors="ignore") as fh:
                return [l.rstrip("\n") for l in fh if l.strip()]
        except OSError:
            return None

    def status(self, name):
        """Exit code in status/<name>, or None when the rung did not run."""
        v = self.lines(f"status/{name}")
        if v is None:
            return None
        try:
            return int(v[0])
        except (IndexError, ValueError):
            self.unreadable.append(f"status/{name}")
            return None


def mutation(art):
    """Counts over the mutants of the targeted (changed) functions only; mutants
    left 'not checked' or 'skipped' are not in the denominator."""
    results, targets = art.lines("mutmut-results.txt"), art.lines("mutmut-targets.txt")
    if results is None or targets is None:
        return None
    statuses = Counter()
    for l in results:
        name, _, status = l.strip().rpartition(": ")
        if name and any(fnmatch.fnmatchcase(name, t) for t in targets):
            statuses[status.strip()] += 1
    checked = sum(statuses.values()) - statuses["not checked"] - statuses["skipped"]
    score = None if checked <= 0 else round((statuses["killed"] + statuses["timeout"]) / checked * 100, 1)
    return {"score": score, "checked": checked, "counts": statuses, "timeouts": art.status("mutmut-timeouts") or 0}


def evaluate_gate(s, args, ch_errors, ch_timeouts, unv_hr, mut, unreadable):
    """(fail, warn) lists; s is the summary dict."""
    fail, warn = [], []
    if unreadable:
        fail.append(f"tool output could not be parsed: {', '.join(unreadable)}")
    if s["counterexamples"]:
        fail.append(f"{s['counterexamples']} CrossHair counterexample(s): a stated contract is false")
    if ch_errors:
        fail.append(f"CrossHair could not analyse {len(ch_errors)} file(s) (import error or crash): {', '.join(ch_errors[:5])}")
    if ch_timeouts:
        warn.append(f"CrossHair stopped at its time budget on {len(ch_timeouts)} file(s); their results are partial")
    if s["mypy"]:
        fail.append("mypy --strict reported errors on mapped paths")
    if s["properties"] not in (None, 0, 5):
        fail.append("pytest -m property failed")
    if s["bare_high_risk"]:
        blocks = s["strict"] or args.tier == "standard"
        (fail if blocks else warn).append(
            f"{s['bare_high_risk']} changed public function(s) on high-risk paths with no contract")
    if unv_hr and args.tier == "standard":
        fail.append(f"{len(unv_hr)} contract(s) on high-risk paths not confirmed within budget (tier standard)")
    if s["unverified"]:
        warn.append(f"{s['unverified']} contract(s) not confirmed within budget")
    if s["diff_differs"]:
        warn.append(f"{s['diff_differs']} refactored function(s) differ from base on some input")
    if mut and mut["timeouts"]:
        warn.append(f"mutmut timed out on {mut['timeouts']} target(s); the mutation score is partial")
    score = mut["score"] if mut else None
    if score is not None and args.mutation_threshold > 0 and score < args.mutation_threshold:
        fail.append(f"mutation score {score}% under the {args.mutation_threshold}% threshold")
    elif score is not None and mut["counts"]["survived"]:
        warn.append(f"{mut['counts']['survived']} surviving mutant(s) in the changed functions")
    return fail, warn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--art", required=True)
    ap.add_argument("--tier", default="baseline", choices=["baseline", "standard"])
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--per-condition", default="45")
    ap.add_argument("--mutation-threshold", type=float, default=0)
    ap.add_argument("--gate", action="store_true")
    args = ap.parse_args()
    art = Art(args.art)

    census = art.json("census.json", [])
    ch = art.json("crosshair.json", {"counterexamples": [], "unverified": [], "exhausted": []})
    dbh = art.json("diffbehavior.json", None)
    mut = mutation(art)
    mypy_rc, pytest_rc, ch_rc = art.status("mypy"), art.status("properties"), art.status("crosshair")
    ch_errors = art.lines("status/crosshair-errors") or []
    ch_timeouts = art.lines("status/crosshair-timeouts") or []
    cex, unv, exh = ch["counterexamples"], ch["unverified"], ch["exhausted"]
    contracted = [r for r in census if r["contracts"]]
    bare_hr = [r for r in census if r["high_risk"] and not r["contracts"]]
    opaque = [r for r in census if r["opaque"]]

    def owner(d):
        """The census row whose span holds a CrossHair line (decorator or docstring)."""
        return next((r for r in census if r["file"] == d["file"] and r["first_line"] <= d["line"] <= r["end_line"]), None)

    # a "Not confirmed" behind a C-extension call is a boundary, not a failure
    unv_hr = [d for d in unv if (r := owner(d)) and r["high_risk"] and not r["opaque"]]
    score = mut["score"] if mut else None

    M = [MARKER, "## Verification brief (Python)", ""]
    M += ["### Contract census", ""]
    if not census:
        M += ["No public functions changed in non-test Python files.", ""]
    else:
        M += [f"{len(contracted)} of {len(census)} changed public function(s) carry a contract.", "",
              table(["Function", "Contract", "High-risk path", "Opaque boundary"],
                    [[code(f"{r['file']}:{r['line']}") + " " + code(r["name"]),
                      ", ".join(r["contracts"]) or "**none**",
                      "yes" if r["high_risk"] else "",
                      ", ".join(r["opaque"])] for r in sorted(census, key=lambda r: (not r["high_risk"], bool(r["contracts"])))[:25]]), ""]
        if bare_hr:
            M += [f"> {len(bare_hr)} function(s) on high-risk paths have no postcondition. Nothing below can "
                  "say anything about them: a checker needs a claim to refute.", ""]
        if opaque:
            M += [f"> {len(opaque)} function(s) call into a C extension (GEOS, PROJ, NumPy, GDAL). CrossHair "
                  "cannot see inside it: a \"Not confirmed\" there is an opaque boundary, not a failure. "
                  "Keep the contract on the pure wrapper around the call.", ""]

    M += ["### Static invariants (mypy --strict)", ""]
    M += ["_Not run._" if mypy_rc is None else "clean" if mypy_rc == 0 else "**errors** (see the job log)", ""]

    M += ["### CrossHair", ""]
    if ch_rc is None:
        M += ["_Not run._", ""]
    else:
        M += [f"{len(cex)} counterexample(s); {len(exh)} contract(s) confirmed over all paths; "
              f"{len(unv)} not confirmed within {args.per_condition}s per condition.", ""]
        if ch_errors:
            err = (art.lines("crosshair.err") or [])[-15:]
            M += [f"**CrossHair could not analyse {len(ch_errors)} file(s)**, so nothing above covers them: "
                  + ", ".join(code(f) for f in ch_errors[:10]) + ". Usually an import error or an import-time "
                  "side effect (network, file write, subprocess) that CrossHair blocks.", ""]
            if err:
                # backticks out, so an error line cannot close the fence and render as markdown
                M += ["<details><summary>crosshair.err (last lines)</summary>", "", "```", *(l.replace("`", "'") for l in err), "```", "", "</details>", ""]
        if ch_timeouts:
            M += [f"CrossHair stopped at its time budget on: {', '.join(code(f) for f in ch_timeouts[:10])}.", ""]
        if cex:
            M += ["A counterexample is a concrete input on which the stated contract is false. "
                  "Either the contract or the code is wrong; the PR decides which.", "",
                  table(["Where", "Counterexample"], [[code(f"{d['file']}:{d['line']}"), code(d["msg"][:160])] for d in cex[:12]]), ""]
        if unv:
            M += ["<details><summary>Not confirmed (budget or opaque call)</summary>", "",
                  table(["Where", "Reason"], [[code(f"{d['file']}:{d['line']}"), code(d["msg"][:140])] for d in unv[:15]]),
                  "", "</details>", ""]
        if not cex and contracted:
            M += ["> \"Confirmed over all paths\" means CrossHair exhausted the symbolic paths it could "
                  "model: as strong as it gets short of a proof. \"Not confirmed\" is bounded confidence; "
                  "raise `crosshair-per-condition-timeout` or move the contract to a pure boundary.", ""]

    M += ["### Properties (pytest -m property)", ""]
    M += ["_Not run._" if pytest_rc is None else "passed" if pytest_rc == 0 else
          "no property tests collected" if pytest_rc == 5 else "**failed** (see the job log)", ""]

    if dbh is not None:
        M += ["### Semantic diff against base", ""]
        M += [table(["Function", "Verdict", "Detail"],
                    [[f"{code(d['file'])} {code(d['function'])}", d["verdict"], code(d["detail"][:120])]
                     for d in sorted(dbh, key=lambda d: d["verdict"] != "differs")[:15]]) or "_Nothing comparable._", ""]

    if mut is not None:
        c = mut["counts"]
        M += ["### Mutation testing", ""]
        if score is None:
            M += ["No checked mutants in the changed functions.", ""]
        else:
            M += [f"Score {score}%: {c['killed']} killed, {c['survived']} survived, {c['timeout']} timed out, "
                  f"{c['no tests']} with no covering test, of {mut['checked']} checked mutant(s) in the changed functions.", "",
                  "A survivor means the code was altered and every test still passed. "
                  "Those lines are executed by the suite but not asserted on. "
                  "Reproduce locally: `mutmut browse`, or `mutmut apply <mutant>`.", ""]

    summary = {"changed_public": len(census), "contracted": len(contracted),
               "bare_high_risk": len(bare_hr), "counterexamples": len(cex), "unverified": len(unv),
               "exhausted": len(exh),
               "diff_differs": None if dbh is None else sum(1 for d in dbh if d["verdict"] == "differs"),
               "mutation_score": score, "mypy": mypy_rc, "properties": pytest_rc,
               "opaque": len(opaque), "strict": args.strict, "tool": "python"}
    fail, warn = evaluate_gate(summary, args, ch_errors, ch_timeouts, unv_hr, mut, art.unreadable)

    M += ["### Gate", ""]
    M += [f"- **blocks:** {f}" for f in fail] + [f"- advisory: {w}" for w in warn] or ["Nothing blocks and nothing is advisory."]
    M += ["", "### What this workflow did not establish", "",
          "- That a contract states what the acceptance criterion meant.",
          "- Anything about functions with no contract.",
          "- Anything inside C or cgo extensions (GEOS, NumPy, PROJ) called from a contracted function.",
          "- That the implementation matches its TLA+ or Lean model.", "",
          "Rungs and verdicts: docs/verification.md.", ""]
    with open(os.path.join(args.art, "verify-brief.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(M) + "\n")
    with open(os.path.join(args.art, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    # the workflow posts the brief first and gates on gate.json last, so a red
    # build always arrives with its explanation attached to the PR
    with open(os.path.join(args.art, "gate.json"), "w") as fh:
        json.dump({"tier": args.tier, "fail": fail, "warn": warn}, fh, indent=2)
        fh.write("\n")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"counterexamples={len(cex)}\nunverified={len(unv)}\nbare-high-risk={len(bare_hr)}\n"
                     f"mutation-score={'' if score is None else score}\nblocking={len(fail)}\n")
    for w in warn:
        print(f"  warn: {w}")
        print(f"::warning title=verify-python::{esc(w)}")
    for f in fail:
        print(f"  FAIL: {f}")
        print(f"::error title=verify-python::{esc(f)}")
    print(f"\n{len(fail)} blocking, {len(warn)} advisory")
    return 1 if (args.gate and fail) else 0


if __name__ == "__main__":
    sys.exit(main())
