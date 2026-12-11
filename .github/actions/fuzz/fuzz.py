#!/usr/bin/env python3
"""Time-boxed fuzz driver for atheris, go test -fuzz and cargo-fuzz (issue #76).

Usage: fuzz.py --runtime python|go|rust --targets T[,T...] --duration 10m
                --crash-dir DIR [--corpus-dir testdata/fuzz] [--python python3]
                [--output report.json] [--budget-minutes N]

Targets: python = path to an atheris script (its corpus lives in
<corpus-dir>/<script stem>/); go = "<package dir>:<FuzzFunc>" ("." when no
package is given; the corpus is Go's own testdata/fuzz/<FuzzFunc>/ and the
build cache); rust = cargo-fuzz target name (corpus fuzz/corpus/<target>/).
Each target runs for the duration; a crash input found is copied into
<crash-dir>/<target>/ and listed in the summary and report. A target that
did not run (missing script, build error, no matching Go fuzz function) is
an error, counted apart from crashes. report.json is rewritten after every
target, so a job killed part-way keeps the earlier results. Exit 1 when any
target crashed or failed to run. Standard library only.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

UNITS = {"s": 1, "m": 60, "h": 3600}
CRASH_PREFIXES = ("crash-", "timeout-", "oom-", "leak-")
# Per-target allowance on top of the duration, in seconds: setup, the final
# minimisation and, for rust, building the target. Also used by the budget check.
OVERHEAD = {"python": 180, "go": 600, "rust": 1800}


def seconds(text):
    m = re.fullmatch(r"(\d+)([smh]?)", text.strip())
    if not m or int(m.group(1)) == 0:
        # libFuzzer reads -max_total_time=0 as "no limit", so 0 is refused.
        raise SystemExit(f"duration must look like 30s, 10m or 1h and be above zero, got {text!r}")
    return int(m.group(1)) * UNITS[m.group(2) or "s"]


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def run(cmd, timeout, cwd=None):
    """Run cmd in its own session; on timeout kill the whole group (go and
    cargo start the fuzz binary as a child, which would otherwise keep running)."""
    try:
        p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace", start_new_session=True)
    except OSError as e:
        return 127, f"{cmd[0]}: {e}"
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        return 124, (out or "") + "\n(timed out)"


def tail(text, n=15):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-n:])


def fuzz_python(target, secs, corpus_dir, crash_dir, python):
    stem = os.path.splitext(os.path.basename(target))[0]
    corpus = os.path.join(corpus_dir, stem)
    os.makedirs(corpus, exist_ok=True)
    os.makedirs(crash_dir, exist_ok=True)
    cmd = [python, target, corpus, f"-max_total_time={secs}", f"-artifact_prefix={crash_dir}/", "-timeout=30", "-print_final_stats=1"]
    rc, out = run(cmd, secs + OVERHEAD["python"])
    crashes = sorted(f for f in os.listdir(crash_dir) if f.startswith(CRASH_PREFIXES))
    return rc, out, [os.path.join(crash_dir, f) for f in crashes]


def fuzz_go(target, secs, crash_dir):
    pkg, _, func = target.rpartition(":")
    pkg = pkg or "."
    os.makedirs(crash_dir, exist_ok=True)
    cmd = ["go", "test", "-run", "^$", "-fuzz", f"^{func}$", f"-fuzztime={secs}s", pkg]
    rc, out = run(cmd, secs + OVERHEAD["go"])
    if rc == 0 and "no fuzz tests to fuzz" in out:
        # go test exits 0 when -fuzz matches nothing: a renamed or misspelt target
        return 1, out + f"\nno fuzz function matches {func} in {pkg}", []
    crashes = []
    # a new crasher ("Failing input written to ...") or a corpus entry that
    # fails on replay ("failure while testing seed corpus entry: FuzzX/<name>")
    sources = [m.group(1) for m in re.finditer(r"Failing input written to (\S+)", out)]
    for m in re.finditer(r"failure while testing seed corpus entry: (Fuzz\w+)/(\S+)", out):
        path = os.path.join("testdata", "fuzz", m.group(1), m.group(2))
        if os.path.exists(os.path.join(pkg, path)):
            sources.append(path)
        else:
            # an f.Add seed (FuzzX/seed#0) has no file: record the failure so it still counts
            dst = os.path.join(crash_dir, "seed-" + re.sub(r"[^A-Za-z0-9_.-]+", "_", m.group(2)) + ".txt")
            with open(_contained(dst, crash_dir), "w") as fh:
                fh.write(f"{m.group(1)} f.Add seed {m.group(2)} fails\n\n{tail(out, 40)}\n")
            if dst not in crashes:
                crashes.append(dst)
    for rel in sources:
        src = rel if os.path.isabs(rel) else os.path.join(pkg, rel)
        dst = os.path.join(crash_dir, os.path.basename(src))
        try:
            # the path comes from the target's own output: never copy a runner file into the artefact
            src = _contained(src)
        except SystemExit:
            print(f"::warning title=fuzz::{rel!r} is outside the workspace and temp; not copied")
            continue
        if os.path.exists(src) and dst not in crashes:
            shutil.copyfile(src, dst)
            crashes.append(dst)
    return rc, out, crashes


def fuzz_rust(target, secs, crash_dir):
    os.makedirs(crash_dir, exist_ok=True)
    cmd = ["cargo", "+nightly", "fuzz", "run", target, "--", f"-max_total_time={secs}", "-timeout=30"]
    rc, out = run(cmd, secs + OVERHEAD["rust"])
    art = os.path.join("fuzz", "artifacts", target)
    crashes = []
    if os.path.isdir(art):
        for f in sorted(os.listdir(art)):
            if f.startswith(CRASH_PREFIXES):
                dst = os.path.join(crash_dir, f)
                shutil.copyfile(os.path.join(art, f), dst)
                crashes.append(dst)
    return rc, out, crashes


def crash_dir_names(targets):
    """One directory name per target; a name the cleanup maps twice gets a suffix."""
    names, seen = [], set()
    for t in targets:
        base = re.sub(r"[^A-Za-z0-9_.-]+", "_", t.removeprefix("./")).strip("._") or "target"
        name, i = base, 2
        while name in seen:
            name, i = f"{base}-{i}", i + 1
        seen.add(name)
        names.append(name)
    return names


def write_report(path, args, results):
    if path:
        with open(_contained(path), "w") as fh:
            json.dump({"runtime": args.runtime, "duration": args.duration, "results": results}, fh, indent=1)
            fh.write("\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", required=True, choices=["python", "go", "rust"])
    ap.add_argument("--targets", required=True)
    ap.add_argument("--duration", default="10m")
    ap.add_argument("--crash-dir", required=True)
    ap.add_argument("--corpus-dir", default="testdata/fuzz")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--output")
    ap.add_argument("--budget-minutes", type=int, default=0,
                    help="refuse to start when targets x (duration + overhead) exceeds this (the job timeout)")
    args = ap.parse_args()
    secs = seconds(args.duration)
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    if not targets:
        raise SystemExit("no targets given")
    need = len(targets) * (secs + OVERHEAD[args.runtime] // 3)
    if args.budget_minutes and need > args.budget_minutes * 60:
        raise SystemExit(f"{len(targets)} target(s) x {args.duration} need about {need // 60} min, "
                         f"more than timeout-minutes {args.budget_minutes}: raise timeout-minutes, "
                         "shorten duration or split the targets over several calls")
    os.makedirs(args.crash_dir, exist_ok=True)

    results = []
    for target, name in zip(targets, crash_dir_names(targets)):
        crash_dir = os.path.join(args.crash_dir, name)
        print(f"== {args.runtime} {target}: {secs}s", flush=True)
        if args.runtime == "python":
            rc, out, crashes = fuzz_python(target, secs, args.corpus_dir, crash_dir, args.python)
        elif args.runtime == "go":
            rc, out, crashes = fuzz_go(target, secs, crash_dir)
        else:
            rc, out, crashes = fuzz_rust(target, secs, crash_dir)
        print(tail(out, 25), flush=True)
        status = "crash" if crashes else ("error" if rc != 0 else "ok")
        last = tail(out, 1)
        for c in crashes:
            print(f"::error title=fuzz {target}::crash input {os.path.basename(c)} (sha256 {sha256(c)[:12]}); {last}")
        if status == "error":
            print(f"::error title=fuzz {target}::target did not run cleanly (exit {rc}); see the log")
        results.append({"target": target, "status": status, "exit": rc,
                        "crashes": [{"file": c, "sha256": sha256(c)} for c in crashes], "log_tail": tail(out, 15)})
        write_report(args.output, args, results)

    def named(status):
        return [r["target"] for r in results if r["status"] == status]

    n_crash = sum(len(r["crashes"]) for r in results)
    summary = [f"## Fuzz ({args.runtime}): {len(results)} target(s) x {args.duration}, {n_crash} crash input(s), "
               f"{len(named('crash'))} crashing target(s), {len(named('error'))} target(s) that did not run", "",
               "| Target | Result | Crash inputs |", "|---|---|---|"]
    for r in results:
        files = ", ".join(f"`{os.path.basename(c['file'])}`" for c in r["crashes"]) or "none"
        summary.append(f"| `{r['target']}` | {r['status']} | {files} |")
    for r in results:
        if r["status"] != "ok":
            summary += ["", f"### {r['target']}", "", "```", r["log_tail"].replace("```", "'''"), "```"]
    text = "\n".join(summary) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"crash-count={n_crash}\ncrashing-targets={','.join(named('crash'))}\n"
                     f"error-count={len(named('error'))}\nerror-targets={','.join(named('error'))}\n")
    return 1 if n_crash or named("error") else 0


if __name__ == "__main__":
    sys.exit(main())
