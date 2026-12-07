"""Validate reviewed OpenVEX statements, flag stale ones against the SBOM,
and write a CycloneDX VEX copy for Dependency-Track (issue #232).

Usage: vex.py --statements DIR --sbom SBOM.json --cyclonedx OUT.json
DIR holds one OpenVEX document per decision (*.json, as `vexctl create`
writes them). Every statement needs a vulnerability name, at least one
product, a valid status, a justification when not_affected and an action
statement when affected, status_notes when fixed, and a version in every
package-URL product; any violation is an ::error and exit 1. Products
must be OpenVEX 0.2 objects with an @id. A statement none of whose product
package URLs appears in the SBOM is reported stale. grype ignores
subcomponents on an SBOM scan, so a statement that lists any gets a warning.
Prints statement-count and stale-count for GITHUB_OUTPUT.
"""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote

STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {
    # OpenVEX justification -> CycloneDX analysis.justification
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
SOURCES = {"CVE": "NVD", "GHSA": "GITHUB"}  # Dependency-Track source names; anything else is OSV
STATES = {"not_affected": "not_affected", "affected": "exploitable", "fixed": "resolved",
          "under_investigation": "in_triage"}


def esc(text, prop=False):
    """Escape workflow-command data (prop=True: a property value such as file=)."""
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def cell(text):
    """One markdown table cell: no pipes or line breaks."""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def strip_qualifiers(purl):
    """Package URL without qualifiers or subpath, percent-decoded (syft writes %40 for npm scopes)."""
    return unquote(purl.split("?")[0].split("#")[0])


def qualifiers(purl):
    return dict(parse_qsl(purl.split("#")[0].partition("?")[2]))


def find_ref(refs, purl):
    """bom-ref of the SBOM package a statement product names, as grype matches it: same
    package URL, and every qualifier the statement gives is on the SBOM purl. Else None."""
    want = qualifiers(purl).items()
    return next((ref for have, ref in refs.get(strip_qualifiers(purl), []) if want <= have.items()), None)


def sbom_refs(path):
    """purl (without qualifiers) -> [(qualifiers, bom-ref)], from CycloneDX components or SPDX packages."""
    doc = json.loads(Path(path).read_text())
    refs = {}

    def walk(components):
        for c in components or []:
            if c.get("purl"):
                refs.setdefault(strip_qualifiers(c["purl"]), []).append((qualifiers(c["purl"]), c.get("bom-ref") or c["purl"]))
            walk(c.get("components"))

    walk(doc.get("components"))
    if doc.get("packages"):
        print("::warning title=vex::SPDX SBOM: vex.cyclonedx.json refers to package URLs, not bom-refs, "
              "so Dependency-Track cannot link it to components. Pass the CycloneDX SBOM instead", file=sys.stderr)
    for pkg in doc.get("packages", []):
        for ref in pkg.get("externalRefs", []):
            if ref.get("referenceType") == "purl":
                loc = ref["referenceLocator"]
                refs.setdefault(strip_qualifiers(loc), []).append((qualifiers(loc), loc))
    return refs


def check(path, doc):
    errors = []
    if not str(doc.get("@context", "")).startswith("https://openvex.dev/ns"):
        errors.append("not an OpenVEX document (@context)")
    statements = doc.get("statements") or []
    if not statements:
        errors.append("no statements")
    for i, st in enumerate(statements, 1):
        where = f"statement {i}"
        if not (st.get("vulnerability") or {}).get("name"):
            errors.append(f"{where}: vulnerability.name missing")
        products = st.get("products") or []
        if not products or not all(isinstance(p, dict) and p.get("@id") for p in products):
            errors.append(f"{where}: every product needs an @id (OpenVEX 0.2 product objects)")
        status = st.get("status")
        if status not in STATUSES:
            errors.append(f"{where}: status '{status}' is not one of {', '.join(sorted(STATUSES))}")
        justification = st.get("justification")
        if status == "not_affected" and justification not in JUSTIFICATIONS:
            errors.append(f"{where}: not_affected needs a justification ({', '.join(sorted(JUSTIFICATIONS))})")
        elif justification is not None and justification not in JUSTIFICATIONS:
            errors.append(f"{where}: justification '{justification}' is not one of {', '.join(sorted(JUSTIFICATIONS))}")
        if status == "affected" and not st.get("action_statement"):
            errors.append(f"{where}: affected needs an action_statement")
        if status == "fixed" and not st.get("status_notes"):
            errors.append(f"{where}: fixed needs status_notes (the patched build or backport commit)")
        # A package URL without a version can match every version of the package.
        for p in products:
            pid = p.get("@id", "") if isinstance(p, dict) else ""
            if pid.startswith("pkg:") and "@" not in strip_qualifiers(pid):
                errors.append(f"{where}: product {pid} has no version; name the exact version from the SBOM")
    for e in errors:
        print(f"::error file={esc(path, True)},title=vex::{esc(e)}", file=sys.stderr)
    return not errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--statements", required=True)
    ap.add_argument("--sbom", required=True)
    ap.add_argument("--cyclonedx", required=True)
    args = ap.parse_args()

    refs = sbom_refs(args.sbom)
    files = sorted(Path(args.statements).glob("*.json"))
    if not files:
        sys.exit(f"::error title=vex::no OpenVEX documents (*.json) in {args.statements}")
    ok, vulns, rows, stale, count = True, [], [], 0, 0
    for path in files:
        doc = json.loads(path.read_text())
        if not check(path, doc):
            ok = False
            continue
        for st in doc["statements"]:
            ids = [p["@id"] for p in st["products"]]
            matched = [r for r in (find_ref(refs, i) for i in ids) if r]
            name = st["vulnerability"]["name"]
            if any(p.get("subcomponents") for p in st["products"]) or st.get("subcomponents"):
                print(f"::warning file={esc(path, True)},title=vex::{esc(name)}: grype ignores subcomponents on an "
                      "SBOM scan; make the package URL the product", file=sys.stderr)
            if not matched:
                stale += 1
                print(f"::warning file={esc(path, True)},title=vex::{esc(name)}: none of {esc(', '.join(ids))} is in "
                      "the SBOM; the statement is stale (remove it, or update the package URL)", file=sys.stderr)
            analysis = {"state": STATES[st["status"]]}
            if st.get("justification"):
                analysis["justification"] = JUSTIFICATIONS[st["justification"]]
            detail = st.get("impact_statement") or st.get("action_statement") or st.get("status_notes")
            if detail:
                analysis["detail"] = detail
            # One entry per ID: Dependency-Track matches a VEX entry on id and source, and may
            # record the finding under the CVE (NVD) or the GHSA (GitHub).
            for vid in [name] + st["vulnerability"].get("aliases", []):
                vulns.append({"id": vid, "source": {"name": SOURCES.get(vid.split("-")[0], "OSV")},
                              "analysis": analysis, "affects": [{"ref": r} for r in matched or ids]})
            count += 1
            rows.append(f"| {cell(name)} | {cell(st['status'])} | {cell(st.get('justification', '-'))} | "
                        f"{cell(', '.join(ids))} | `{cell(path.name)}` | {'stale' if not matched else 'in SBOM'} |")
    if not ok:
        sys.exit(1)

    Path(args.cyclonedx).write_text(json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "vulnerabilities": vulns}, indent=2))
    summary = ["### VEX statements", "", "| Vulnerability | Status | Justification | Packages | File | SBOM |",
               "|---|---|---|---|---|---|", *rows]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(summary) + "\n")
    print(f"statement-count={count}")
    print(f"stale-count={stale}")


if __name__ == "__main__":
    main()
