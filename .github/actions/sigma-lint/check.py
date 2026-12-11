#!/usr/bin/env python3
"""Sigma rule lint, test-case check and SIEM conversion (issue #177).

Usage: check.py --rules-dir DIR --tests-dir DIR [--require-test-case]
                [--junit check.xml] [--backend splunk --pipeline NAME_OR_FILE --output-dir DIR]
                [--sigma CMD] [--stale-days 365] [--today YYYY-MM-DD] [--output report.json]

Runs in the virtualenv that holds sigma-cli, so PyYAML is available.

1. Every *.yml and *.yaml under --rules-dir is parsed. A rule needs an `id`
   that is a UUID and that no other rule uses (test cases and converted
   queries are keyed by it). Documents with a `filter` section are Sigma
   filters: they need no test case, are not converted on their own and are
   applied to every rule they name during conversion.
2. Rule errors from `sigma check --junitxml` (--junit) are errors;
   validation issues are warnings.
3. Test case: <tests-dir>/<rule id>.yml (or .yaml) with `technique` (ATT&CK
   id), `source` (atomic:<guid>, stratus:<technique id> or manual, which
   needs `steps`) and `expect` (detected|prevented); schema in
   docs/validation.md section 7. A missing or malformed test case is an
   error with --require-test-case, a warning otherwise. A test case with no
   rule is a warning (orphan).
4. With --backend, each rule is converted on its own (`sigma convert
   --fail-unsupported`, with every filter) into --output-dir/<rule id>.txt; a
   correlation rule is converted together with the rules it references. A
   failed or empty conversion is an error.
5. Job summary: rule count, rules without a test case, conversion failures,
   rules per logsource product, rules whose `modified` (or `date`) is older
   than --stale-days.
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import xml.parsers.expat

import yaml

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
SOURCE = re.compile(r"^(atomic:[0-9a-fA-F-]{36}|stratus:[a-z0-9.-]+|manual)$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EXTS = (".yml", ".yaml")


class Report:
    """Errors and warnings as (file, message); file is '' when none applies."""

    def __init__(self):
        self.errors, self.warnings = [], []

    def error(self, file, msg):
        self.errors.append((file, msg))

    def warn(self, file, msg):
        self.warnings.append((file, msg))

    def either(self, as_error, file, msg):
        (self.errors if as_error else self.warnings).append((file, msg))


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def parse_xml(path):
    """ElementTree root of the file at path; a DTD is refused, so no entity is declared or expanded."""
    with open(_contained(path), "rb") as fh:
        data = fh.read()

    def refuse(*_):
        raise ValueError(f"{path}: a DTD is not allowed")
    p = xml.parsers.expat.ParserCreate()
    p.StartDoctypeDeclHandler = refuse
    p.Parse(data, True)
    return ET.fromstring(data)


def rel(path):
    """Repository-relative, normalised path with forward slashes."""
    return os.path.relpath(os.path.normpath(path), os.getcwd()).replace(os.sep, "/")


def load(path):
    """Parse a YAML file; raise ValueError with a one-line reason."""
    try:
        with open(_contained(path), encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {str(e).splitlines()[0]}")
    except UnicodeDecodeError:
        raise ValueError("not UTF-8 text")
    except OSError as e:
        raise ValueError(f"cannot be read: {e.strerror}")


def rule_date(rule):
    for key in ("modified", "date"):
        v = rule.get(key)
        if isinstance(v, datetime.datetime):
            return v.date()
        if isinstance(v, datetime.date):
            return v
        if isinstance(v, str):
            for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
                try:
                    return datetime.datetime.strptime(v, fmt).date()
                except ValueError:
                    pass
    return None


def esc_data(s):
    """Workflow-command message encoding."""
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    """Workflow-command property encoding."""
    return esc_data(s).replace(":", "%3A").replace(",", "%2C")


def load_rules(rules_dir, broken, report):
    """Return {path: rule} for detection and correlation rules and {path: rule} for filters."""
    rules, filters = {}, {}
    if not os.path.isdir(rules_dir):
        report.error("", f"rules directory {rules_dir} does not exist")
        return rules, filters
    for dirpath, _, files in sorted(os.walk(rules_dir)):
        for f in sorted(files):
            if not f.endswith(EXTS):
                continue
            path = rel(os.path.join(dirpath, f))
            try:
                rule = load(path)
            except ValueError as e:
                report.error(path, f"{path}: {e}")
                continue
            if not isinstance(rule, dict):
                report.error(path, f"{path}: not a Sigma rule mapping")
                continue
            (filters if "filter" in rule else rules)[path] = rule
    seen = {}
    for path, rule in {**rules, **filters}.items():
        rid = str(rule.get("id") or "")
        if not rid:
            report.error(path, f"{path}: rule has no id; test cases and converted queries are keyed by it")
        elif not UUID.match(rid):
            if path not in broken:  # sigma check already reported it (SigmaIdentifierError)
                report.error(path, f"{path}: id \"{rid}\" is not a UUID")
        elif rid.lower() in seen:
            report.error(path, f"{path}: id {rid} is also used by {seen[rid.lower()]}; each rule needs its own id and test case")
        else:
            seen[rid.lower()] = path
    return rules, filters


def read_junit(junit, report):
    """Report sigma check results; return the rule files with a rule error."""
    broken = set()
    if not junit or not os.path.exists(junit):
        return broken
    for case in parse_xml(junit).iter("testcase"):
        kind = case.get("classname", "")
        raw = case.get("file", "")
        file = rel(raw) if raw else ""
        for failure in case.iter("failure"):
            msg = (failure.text or "").strip().replace(raw, file) if raw else (failure.text or "").strip()
            level = failure.get("message", "").rsplit(":", 1)[-1].strip().upper()
            if kind.endswith("Error") or level == "ERROR":
                report.error(file, f"{file}: {kind}: {msg}")
                broken.add(file)
            else:
                report.warn(file, f"{file}: {kind} ({level.lower()}): {msg}")
    return broken


def check_test_case(path, msgs):
    """Return the parsed test case when well formed; else append messages and return None."""
    try:
        tc = load(path)
    except ValueError as e:
        msgs.append(f"{path}: {e}")
        return None
    if not isinstance(tc, dict):
        msgs.append(f"{path}: must be a mapping with technique, source and expect")
        return None
    before = len(msgs)
    if not TECHNIQUE.match(str(tc.get("technique", ""))):
        msgs.append(f"{path}: \"technique\" must be an ATT&CK id such as T1078.004, got \"{tc.get('technique', '')}\"")
    if not SOURCE.match(str(tc.get("source", ""))):
        msgs.append(f"{path}: \"source\" must be atomic:<test guid>, stratus:<technique id> or manual, got \"{tc.get('source', '')}\"")
    elif tc.get("source") == "manual" and not str(tc.get("steps", "")).strip():
        msgs.append(f"{path}: a manual source needs \"steps\"")
    if tc.get("expect") not in ("detected", "prevented"):
        msgs.append(f"{path}: \"expect\" must be detected or prevented, got \"{tc.get('expect', '')}\"")
    return tc if len(msgs) == before else None


def check_test_cases(rules, filters, broken, tests_dir, require, report):
    """Return (rules without a valid test case, {rule path: test case})."""
    missing, covered = [], {}
    for path, rule in rules.items():
        rid = str(rule.get("id") or "")
        if path in broken or not UUID.match(rid):
            continue
        found = [p for p in (f"{tests_dir}/{rid}{ext}" for ext in EXTS) if os.path.exists(p)]
        if not found:
            missing.append(path)
            report.either(require, path, f"{path}: no test case {tests_dir}/{rid}.yml (technique, source, expect)")
            continue
        tc_path = rel(found[0])
        msgs = []
        tc = check_test_case(tc_path, msgs)
        if tc is not None:
            covered[path] = tc
        else:
            missing.append(path)
            for m in msgs:
                report.either(require, tc_path, m)
    ids = {str(r.get("id")).lower() for r in {**rules, **filters}.values() if r.get("id")}
    if os.path.isdir(tests_dir):
        for f in sorted(os.listdir(tests_dir)):
            stem, ext = os.path.splitext(f)
            if ext in EXTS and stem.lower() not in ids:
                report.warn(rel(os.path.join(tests_dir, f)), f"{rel(os.path.join(tests_dir, f))}: test case for no rule (orphan)")
    return missing, covered


def referenced(rule, rules):
    """Paths of the rules a correlation rule names (by id or name)."""
    names = {str(n) for n in ((rule.get("correlation") or {}).get("rules") or [])} if isinstance(rule.get("correlation"), dict) else set()
    return [p for p, r in rules.items() if str(r.get("id")) in names or str(r.get("name")) in names]


def convert(rules, filters, broken, args, report):
    """Convert each rule into <output-dir>/<rule id>.txt; return (converted, failed)."""
    converted, failed = [], []
    out_dir = args.output_dir or "converted"
    os.makedirs(out_dir, exist_ok=True)
    base = args.sigma.split() + ["convert", "-t", args.backend, "--fail-unsupported"]
    base += ["-p", args.pipeline] if args.pipeline else ["--without-pipeline"]
    for f in filters:
        base += ["--filter", f]
    for path, rule in rules.items():
        rid = str(rule.get("id") or "")
        if path in broken or not UUID.match(rid):
            continue  # already an error; converted after it is fixed
        out = os.path.join(out_dir, f"{rid.lower()}.txt")
        with tempfile.TemporaryDirectory() as tmp:
            # sigma convert resolves a correlation's rule references only within one input
            # directory, so the correlation and the rules it names are copied into one
            for i, p in enumerate([path] + referenced(rule, rules)):
                shutil.copy(p, os.path.join(tmp, f"{i}{os.path.splitext(p)[1]}"))
            p = subprocess.run(base + ["-P", "*.y*ml", "-o", out, tmp], capture_output=True, text=True)
        empty = p.returncode == 0 and (not os.path.exists(out) or not open(out, encoding="utf-8").read().strip())
        if p.returncode == 0 and not empty:
            converted.append(path)
            continue
        failed.append(path)
        tail = [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip() and ln != "Parsing Sigma rules"]
        reason = "no query produced" if empty else (tail[-1] if tail else f"exit {p.returncode}")
        report.error(path, f"{path}: conversion to {args.backend} failed: {reason}")
        if os.path.exists(out):
            os.remove(out)
    return converted, failed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules-dir", default="detections/rules")
    ap.add_argument("--tests-dir", default="detections/tests")
    ap.add_argument("--require-test-case", action="store_true")
    ap.add_argument("--junit", default="")
    ap.add_argument("--backend", default="none")
    ap.add_argument("--pipeline", default="")
    ap.add_argument("--output-dir", default="")
    ap.add_argument("--sigma", default="sigma")
    ap.add_argument("--stale-days", type=int, default=365)
    ap.add_argument("--today", type=datetime.date.fromisoformat, default=datetime.date.today())
    ap.add_argument("--output")
    args = ap.parse_args()
    tests_dir = rel(args.tests_dir)
    backend = args.backend not in ("", "none")

    report = Report()
    broken = read_junit(args.junit, report)
    rules, filters = load_rules(args.rules_dir, broken, report)
    missing, covered = check_test_cases(rules, filters, broken, tests_dir, args.require_test_case, report)
    converted, failed = convert(rules, filters, broken, args, report) if backend and rules else ([], [])

    stale, products = [], {}
    for path, rule in rules.items():
        d = rule_date(rule)
        if d and (args.today - d).days > args.stale_days:
            stale.append((path, d.isoformat()))
            report.warn(path, f"{path}: last modified {d.isoformat()}, not changed for over {args.stale_days} days (review it)")
        logsource = rule.get("logsource")
        product = str((logsource.get("product") if isinstance(logsource, dict) else None) or "unknown")
        products[product] = products.get(product, 0) + 1

    for level, items in (("error", report.errors), ("warning", report.warnings)):
        for file, msg in items:
            props = (f"file={esc_prop(file)}," if file else "") + "title=sigma-lint"
            print(f"::{level} {props}::{esc_data(msg)}")

    errors = [m for _, m in report.errors]
    warnings = [m for _, m in report.warnings]
    one_line = lambda s: s.replace("\r", " ").replace("\n", " ")  # noqa: E731
    summary = [f"## Sigma lint: {len(rules)} rule(s), {len(filters)} filter(s), {len(missing)} without a test case, "
               f"{len(failed)} conversion failure(s), {len(stale)} not modified in {args.stale_days} days, "
               f"{len(errors)} error(s), {len(warnings)} warning(s)", ""]
    if products:
        summary += ["| Logsource product | Rules |", "|---|---|"] + [f"| {p} | {n} |" for p, n in sorted(products.items())]
    if backend:
        summary += ["", f"Converted to `{args.backend}`" + (f" with pipeline `{args.pipeline}`" if args.pipeline else "") + f": {len(converted)} of {len(rules)}."]
    if missing:
        summary += ["", "### Rules without a valid test case", ""] + [f"- `{p}`" for p in missing]
    if stale:
        summary += ["", f"### Rules not modified in {args.stale_days} days", ""] + [f"- `{p}` (modified {d})" for p, d in stale]
    if errors:
        summary += ["", "### Errors", ""] + [f"- {one_line(e)}" for e in errors]
    if warnings:
        summary += ["", "### Warnings", ""] + [f"- {one_line(w)}" for w in warnings]
    text = "\n".join(summary) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    else:
        print(text)  # every line starts with "#", "|", "-" or "C", so none is a workflow command
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"rule-count={len(rules)}\nmissing-test-count={len(missing)}\nerror-count={len(errors)}\nconverted-count={len(converted)}\n")
    if args.output:
        with open(args.output, "w") as fh:
            json.dump({"rules": sorted(rules), "filters": sorted(filters), "missing": missing,
                       "covered": {p: tc.get("source") for p, tc in covered.items()},
                       "converted": converted, "failed": failed, "stale": stale, "products": products,
                       "errors": errors, "warnings": warnings}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
