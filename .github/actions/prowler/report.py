#!/usr/bin/env python3
"""Gate, job summary and SARIF for prowler OCSF output (issue #78).

Reads one or more `*.ocsf.json` files (JSON arrays written by prowler -M
json-ocsf), keeps failed findings that are not muted, de-duplicated on the
finding uid, and:

- counts them by severity and fails (exit 1) when any is at or above
  --fail-on-severity (docs/gate-policy.md; informational never blocks);
- appends a summary table to --summary (GITHUB_STEP_SUMMARY);
- writes blocking-count and fail-count to --output (GITHUB_OUTPUT);
- with --exclude-from, drops findings whose uid is also in that file (the
  AI-services run repeats Bedrock and SageMaker checks a compliance
  framework already ran) and, with --ocsf-out, writes what is left as OCSF
  for the DefectDojo import;
- writes --sarif when given. prowler's own SARIF writer is meant for IaC: it
  uses the resource name as a file path, so two resources with the same name
  in different regions collide. Here each result is located at
  cloud/<provider>/<account>/<region>/<resource uid> and carries a
  fingerprint of the finding uid, so code scanning tracks one alert per
  resource and check across runs.
"""
import argparse
import hashlib
import json
import re
import sys

ORDER = ["low", "medium", "high", "critical"]
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
SCORE = {"critical": "9.0", "high": "7.0", "medium": "4.0", "low": "2.0", "informational": "0.0"}


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print(f"::error title=prowler::cannot read {path}: {e}")
        sys.exit(2)
    if not isinstance(data, list):
        print(f"::error title=prowler::{path} is not a prowler OCSF array")
        sys.exit(2)
    return data


def uid_of(item):
    return (item.get("finding_info") or {}).get("uid") or json.dumps(item, sort_keys=True)


def load(paths, exclude=frozenset()):
    seen = {}
    for path in paths:
        for item in read(path):
            if item.get("status_code") != "FAIL" or item.get("status") == "Suppressed":
                continue
            uid = uid_of(item)
            if uid not in exclude:
                seen.setdefault(uid, item)
    return list(seen.values())


def severity(item):
    # A severity prowler does not normally emit counts as high (fail closed),
    # as unscored findings do in the checkov gate.
    sev = str(item.get("severity") or "").lower()
    return sev if sev in LEVEL else "high"


def location(item):
    cloud = item.get("cloud") or {}
    res = (item.get("resources") or [{}])[0]
    parts = [
        str(cloud.get("provider") or "cloud"),
        str((cloud.get("account") or {}).get("uid") or "account"),
        str(res.get("region") or cloud.get("region") or "global"),
        str(res.get("uid") or res.get("name") or "resource"),
    ]
    return "cloud/" + "/".join(re.sub(r"[^A-Za-z0-9._-]", "_", p) for p in parts)


def sarif(findings):
    rules, results = {}, []
    for item in findings:
        check = (item.get("metadata") or {}).get("event_code") or "prowler"
        info = item.get("finding_info") or {}
        sev = severity(item)
        remediation = item.get("remediation") or {}
        refs = remediation.get("references") or []
        if check not in rules:
            help_text = (remediation.get("desc") or "") + ("\n\n" + "\n".join(refs) if refs else "")
            rules[check] = {
                "id": check,
                "name": check,
                "shortDescription": {"text": info.get("title") or check},
                "fullDescription": {"text": info.get("desc") or info.get("title") or check},
                "help": {"text": help_text or check},
                "defaultConfiguration": {"level": LEVEL.get(sev, "note")},
                "properties": {"tags": ["security", "cspm"], "security-severity": SCORE.get(sev, "0.0")},
            }
        results.append({
            "ruleId": check,
            "level": LEVEL.get(sev, "note"),
            "message": {"text": item.get("status_detail") or item.get("message") or info.get("title") or check},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": location(item)}}}],
            "partialFingerprints": {"prowlerFindingUid/v1": hashlib.sha256(str(info.get("uid") or location(item) + check).encode()).hexdigest()},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Prowler", "informationUri": "https://github.com/prowler-cloud/prowler", "rules": list(rules.values())}}, "results": results}],
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("files", nargs="+")
    p.add_argument("--fail-on-severity", required=True, choices=ORDER + ["none"])
    p.add_argument("--sarif")
    p.add_argument("--exclude-from", help="OCSF file whose finding uids are dropped")
    p.add_argument("--ocsf-out", help="write the kept failed findings as OCSF")
    p.add_argument("--summary")
    p.add_argument("--output")
    p.add_argument("--title", default="Prowler")
    a = p.parse_args()

    exclude = frozenset(uid_of(i) for i in read(a.exclude_from)) if a.exclude_from else frozenset()
    findings = load(a.files, exclude)
    if a.ocsf_out:
        with open(a.ocsf_out, "w", encoding="utf-8") as f:
            json.dump(findings, f)
    counts = {s: 0 for s in ["critical", "high", "medium", "low", "informational"]}
    by_check = {}
    for item in findings:
        sev = severity(item)
        counts[sev] = counts.get(sev, 0) + 1
        check = (item.get("metadata") or {}).get("event_code") or "prowler"
        title = (item.get("finding_info") or {}).get("title") or check
        by_check.setdefault(check, [sev, title, 0])[2] += 1

    blocking = 0
    if a.fail_on_severity != "none":
        blocking = sum(counts.get(s, 0) for s in ORDER[ORDER.index(a.fail_on_severity):])

    if a.sarif:
        with open(a.sarif, "w", encoding="utf-8") as f:
            json.dump(sarif(findings), f)
    if a.output:
        with open(a.output, "a", encoding="utf-8") as f:
            f.write(f"blocking-count={blocking}\nfail-count={len(findings)}\n")
    if a.summary:
        lines = [f"### {a.title}", "", "| Severity | Failed |", "|---|---|"]
        lines += [f"| {s} | {n} |" for s, n in counts.items()]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        top = sorted(by_check.items(), key=lambda kv: (rank.get(kv[1][0], 4), -kv[1][2], kv[0]))
        if top:
            lines += ["", "| Check | Severity | Title | Resources |", "|---|---|---|---|"]
            lines += [f"| `{c}` | {s} | {t.replace('|', '/')} | {n} |" for c, (s, t, n) in top[:25]]
        lines += ["", f"Gate `fail-on-severity: {a.fail_on_severity}`: {blocking} blocking.", ""]
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    print(f"prowler: {len(findings)} failed findings, {blocking} at or above {a.fail_on_severity}")
    if blocking:
        print(f"::error title=prowler::{blocking} failed findings at or above {a.fail_on_severity}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
