"""Gate GuardDog results against fail-on-severity and a reviewed allowlist, write
SARIF and the job summary (issue #229).

Usage: gate.py --results DIR --sources sources.json --fail-on-severity critical|high|medium|low|none
               [--allowlist .guarddog-allowlist.yml] [--sarif out.sarif]

DIR holds <ecosystem>*.json files, each a list of {dependency, version,
result} as `guarddog <eco> verify --output-format json` writes them. A
package blocks when GuardDog's package label (risk_score.label) is at or above
fail-on-severity, unless every rule behind its risks is allowlisted for that exact
name@version. A package GuardDog could not analyse (errors, or no risk
score) blocks too unless fail-on-severity is none or a reviewer allowlisted the rule
`unanalysed` for it: the gate never passes a package it did not read.
Allowlisted findings stay in the SARIF as suppressed results.
Prints blocking-count, flagged-count, scanned-count and error-count for
GITHUB_OUTPUT; exits 1 when something blocks.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml
from packaging.version import InvalidVersion, Version

RANK = {"no_risks_detected": 0, "low": 1, "suspicious": 2, "high_risk": 3}
# The gate-policy vocabulary mapped onto GuardDog's labels (docs/gate-policy.md):
# critical behaves like high, as GuardDog's top label is high_risk.
THRESHOLD = {"critical": 3, "high": 3, "medium": 2, "low": 1, "none": 99}
LEVEL = {"high": "error", "medium": "warning", "low": "note"}
REQUIRED = ("package", "rule", "reviewer", "date")
ECOSYSTEMS = ("pypi", "npm", "go", "vsix")


def canonical(eco, key):
    """A comparable eco:name@version: GuardDog returns PyPI names and versions normalised."""
    name, _, version = key.rpartition("@")
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
        try:
            version = str(Version(version))
        except InvalidVersion:
            version = version.strip()  # compared as written
    return f"{eco}:{name}@{version}"


def load_allowlist(path, text=None):
    if text is None:
        if not path or not Path(path).is_file():
            return {}
        text = Path(path).read_text()
    doc = yaml.safe_load(text) or {}
    allowed = {}
    for i, entry in enumerate(doc.get("exceptions") or []):
        missing = [k for k in REQUIRED if not isinstance(entry, dict) or not entry.get(k)]
        if missing:
            sys.exit(f"::error file={path},title=malicious-package-check::exception {i + 1} is missing {', '.join(missing)}")
        if not isinstance(entry["date"], datetime.date):
            try:
                datetime.date.fromisoformat(str(entry["date"]))
            except ValueError:
                sys.exit(f"::error file={path},title=malicious-package-check::exception {i + 1} date must be YYYY-MM-DD")
        if entry.get("ecosystem") not in (None, *ECOSYSTEMS):
            sys.exit(f"::error file={path},title=malicious-package-check::exception {i + 1} ecosystem must be one of {', '.join(ECOSYSTEMS)}")
        allowed.setdefault(str(entry["package"]), {})[str(entry["rule"])] = entry
    return allowed


def exceptions_for(allowed, eco, key):
    # An entry with `ecosystem` set clears only that registry's package of the name.
    return {rule: e for rule, e in allowed.get(key, {}).items() if e.get("ecosystem") in (None, eco)}


def added_in_pr(path, base, allowed):
    """Exceptions the PR itself adds: the gate reads the allowlist from the PR head."""
    if not base or not path:
        return set()
    old = subprocess.run(["git", "show", f"{base}:{path}"], capture_output=True, text=True, check=False)
    before = load_allowlist(path, old.stdout) if old.returncode == 0 else {}
    return {(pkg, rule) for pkg, rules in allowed.items() for rule in rules if rule not in before.get(pkg, {})}


def line_of(path, name):
    # The name as a whole token, so `six` does not anchor on `sixer`.
    token = re.compile(r"(?<![\w.@/-])" + re.escape(name) + r"(?![\w.-])", re.IGNORECASE)
    try:
        for n, line in enumerate(Path(path).read_text(errors="replace").splitlines(), 1):
            if token.search(line):
                return n
    except OSError:
        pass
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--sources", required=True)
    ap.add_argument("--fail-on-severity", default="high", choices=sorted(THRESHOLD))
    ap.add_argument("--allowlist", default="")
    ap.add_argument("--sarif", default="")
    ap.add_argument("--base", default="", help="PR base commit: exceptions added since are called out")
    args = ap.parse_args()

    sources = json.loads(Path(args.sources).read_text()) if Path(args.sources).is_file() else {}
    private_file = Path(args.sources).with_name("private.json")  # packages.py: pins GuardDog cannot fetch
    private = json.loads(private_file.read_text()) if private_file.is_file() else {}
    allowed = load_allowlist(args.allowlist)
    new_exceptions = added_in_pr(args.allowlist, args.base, allowed)
    threshold = THRESHOLD[args.fail_on_severity]
    rules, results, rows, seen = {}, [], [], set()
    counts = {"blocking": 0, "flagged": 0, "scanned": 0, "error": 0}

    def unanalysed(eco, key, source, detail):
        # Fail closed: a package GuardDog did not read is never passed as clean.
        exceptions = exceptions_for(allowed, eco, key)
        counts["error"] += 1
        blocks = threshold < 99 and "unanalysed" not in exceptions
        counts["blocking"] += blocks
        rows.append(f"| {eco} | `{key}` | not analysed | {detail[:80]} | `{source}` | "
                    f"{'blocks' if blocks else ('allowlisted' if 'unanalysed' in exceptions else 'reported')} |")
        print(f"::{'error' if blocks else 'warning'} title=malicious-package-check::GuardDog could not analyse {eco} {key}: {detail[:300]}"
              + (f". Fix the cause, or have a reviewer allowlist rule `unanalysed` for {key}" if blocks else ""), file=sys.stderr)

    for file in sorted(Path(args.results).glob("*.json")):
        eco = file.stem.split("-")[0]
        for dep in json.loads(file.read_text() or "[]"):
            name, version = dep.get("dependency", ""), dep.get("version", "")
            key = f"{name}@{version}" if version else name
            source = sources.get(f"{eco}:{key}", dep.get("path", ""))  # a .vsix carries its own path
            result = dep.get("result") or {}
            counts["scanned"] += 1
            seen.add(canonical(eco, key))
            exceptions = exceptions_for(allowed, eco, key)
            if result.get("errors") or "risk_score" not in result:
                unanalysed(eco, key, source, "; ".join(f"{k}: {v}" for k, v in (result.get("errors") or {}).items()) or "no result")
                continue
            label = (result.get("risk_score") or {}).get("label", "no_risks_detected")
            score = (result.get("risk_score") or {}).get("score", 0)
            risks = result.get("risks") or []
            if RANK.get(label, 0) == 0 and not risks:
                continue
            counts["flagged"] += 1
            cleared = bool(risks) and all(r.get("threat_rule") in exceptions for r in risks)
            blocks = RANK.get(label, 0) >= threshold and not cleared
            counts["blocking"] += blocks
            status = "blocks" if blocks else ("allowlisted" if cleared else "reported")
            rows.append(f"| {eco} | `{key}` | {label} ({score}/10) | {', '.join(sorted({r.get('threat_rule', '') for r in risks}))} | `{source}` | {status} |")
            if blocks:
                print(f"::error file={source},line={line_of(source, name)},title=malicious-package-check::"
                      f"{eco} {key}: GuardDog {label} ({score}/10). Remove it, or have a reviewer add each rule for "
                      f"{key} to the allowlist", file=sys.stderr)
            for r in risks:
                rule = r.get("threat_rule") or "guarddog"
                rules[rule] = {"id": rule, "shortDescription": {"text": r.get("threat_description") or rule}}
                sarif = {
                    "ruleId": rule,
                    "level": LEVEL.get(r.get("severity"), "warning"),
                    "message": {"text": f"{eco} {key} (package risk {label}, {score}/10): "
                                        f"{r.get('threat_description', '')} at {r.get('file_path', '')} {r.get('threat_location', '')}".strip()},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": source or "."},
                                                        "region": {"startLine": line_of(source, name)}}}],
                    "partialFingerprints": {"guarddog/v1": f"{eco}:{key}:{rule}:{r.get('threat_location', '')}"},
                }
                if rule in exceptions:
                    e = exceptions[rule]
                    sarif["suppressions"] = [{"kind": "external", "status": "accepted",
                                              "justification": f"reviewed by {e['reviewer']} on {e['date']}: {e.get('reason', '')}".strip(": ")}]
                results.append(sarif)

    # GuardDog skips a package it cannot resolve (registry error, version not
    # published) with only a log line: every listed pin must have a result.
    for listed, path in sorted(sources.items()):
        eco, key = listed.split(":", 1)
        if canonical(eco, key) not in seen:
            counts["scanned"] += 1
            unanalysed(eco, key, path, f"from {private[listed]}, not the public registry GuardDog reads" if listed in private
                       else "GuardDog returned no result (registry lookup failed or version not published)")

    if args.sarif:
        Path(args.sarif).write_text(json.dumps({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "GuardDog", "informationUri": "https://github.com/DataDog/guarddog",
                                          "rules": sorted(rules.values(), key=lambda x: x["id"])}},
                      "results": results}]}, indent=2))

    summary = [f"### Malicious package check (fail-on-severity: {args.fail_on_severity})", "",
               (f"{counts['scanned']} package(s) scanned, {counts['flagged']} flagged, {counts['blocking']} blocking, "
                f"{counts['error']} not fully analysed."), ""]
    if rows:
        summary += ["| Ecosystem | Package | GuardDog label | Rules | Source | Status |", "|---|---|---|---|---|---|", *rows]
    if new_exceptions:
        summary += ["", ("**Allowlist exceptions added in this PR** (they take effect before any review of the file; "
                         "a reviewer must approve them):"), *[f"- `{pkg}` `{rule}`" for pkg, rule in sorted(new_exceptions)]]
        for pkg, rule in sorted(new_exceptions):
            print(f"::warning file={args.allowlist},line={line_of(args.allowlist, pkg)},title=malicious-package-check::"
                  f"exception for {pkg} rule {rule} is added in this PR; it needs a reviewer's approval", file=sys.stderr)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(summary) + "\n")
    else:
        print("\n".join(summary), file=sys.stderr)
    for k, v in counts.items():
        print(f"{k}-count={v}")
    return 1 if counts["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
