#!/usr/bin/env python3
"""privado data-flow report: summary, baseline diff, PR comment (issue #99).

Usage: report.py --report .privado/privado.json [--baseline baseline/privado.json]
                 [--fail-on-new-sinks [--allow-no-baseline]] [--comment comment.md] [--output report.json]

Reads privado's JSON (sources, dataFlow.{storages,leakages,third_parties,
internal_apis,miscellaneous}, collections), lists the data elements, where
they are stored, logged and sent, and the collection points. With a
baseline (the default branch's report) it lists what the PR adds: new
sources, new sinks per category, new third-party destinations, and data
elements that reach a third-party sink they did not reach before. Writes
the job summary, a PR comment body (first line MARKER) and a JSON report.
Exit 1 with --fail-on-new-sinks when any third-party item is new, or when
no baseline is given (nothing could be diffed, so the gate cannot pass)
unless --allow-no-baseline marks a deliberate bootstrap run. A report or
baseline that is missing or not valid JSON is an error (exit 1), never a
first run. Standard library only.
"""

import argparse
import json
import os
import sys
import tempfile


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


MARKER = "<!-- pii-dataflow -->"
GATED = "third_parties"
CATEGORIES = [GATED, "storages", "leakages", "internal_apis", "miscellaneous"]
LABELS = {GATED: "Third parties", "storages": "Storages", "leakages": "Leakages (logs)",
          "internal_apis": "Internal APIs", "miscellaneous": "Other sinks"}


class ReportError(Exception):
    pass


def load(path, what):
    if not os.path.exists(path):
        raise ReportError(f"{what} {path} does not exist")
    try:
        with open(_contained(path), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ReportError(f"{what} {path} is not valid JSON ({exc.__class__.__name__})") from None
    if not isinstance(data, dict):
        raise ReportError(f"{what} {path} is not a privado report object")
    return data


def rel(path):
    for prefix in ("/app/code/", "/app/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def extract(data):
    """Sets that describe the map: sources, sinks per category, destinations, collection endpoints, flows."""
    sources = {s["id"]: s.get("name", s["id"]) for s in data.get("sources") or [] if s.get("id")}
    sinks = {c: {} for c in CATEGORIES}
    flows = set()
    for cat, entries in (data.get("dataFlow") or {}).items():
        if cat not in sinks:
            continue
        for entry in entries or []:
            src = entry.get("sourceId", "")
            for sink in entry.get("sinks") or []:
                sid = sink.get("id", "")
                dests = [u.strip('"') for u in sink.get("apiUrl") or []] or list(sink.get("domains") or [])
                d = sinks[cat].setdefault(sid, {"name": sink.get("name", sid), "destinations": set(), "sources": set(), "files": set()})
                d["destinations"].update(dests)
                d["sources"].add(src)
                for p in sink.get("paths") or []:
                    for node in p.get("path") or []:
                        if node.get("fileName"):
                            d["files"].add(f"{rel(node['fileName'])}:{node.get('lineNumber', '')}")
                flows.add((src, cat, sid))
    destinations = {dest for d in sinks[GATED].values() for dest in d["destinations"]}
    endpoints = set()
    for coll in data.get("collections") or []:
        for c in coll.get("collections") or []:
            for occ in c.get("occurrences") or []:
                if occ.get("endPoint"):
                    endpoints.add(occ["endPoint"])
            if c.get("endPoint"):
                endpoints.add(c["endPoint"])
    return {"sources": sources, "sinks": sinks, "destinations": destinations, "endpoints": endpoints, "flows": flows}


def diff(cur, base):
    """What cur adds over base; empty when there is no base."""
    new = {"sources": set(), "destinations": set(), "sinks": {c: set() for c in CATEGORIES}, "flows": set(), "gated_flows": [], "other_destinations": []}
    if not base:
        return new
    new["sources"] = set(cur["sources"]) - set(base["sources"])
    new["destinations"] = cur["destinations"] - base["destinations"]
    for c in CATEGORIES:
        new["sinks"][c] = set(cur["sinks"][c]) - set(base["sinks"][c])
    new["flows"] = cur["flows"] - base["flows"]
    # a data element newly reaching an existing third-party sink is a new disclosure too
    new["gated_flows"] = sorted((src, sid) for src, cat, sid in new["flows"] if cat == GATED and sid not in new["sinks"][GATED])
    # destinations that belong to a new sink are reported with that sink
    new["other_destinations"] = sorted(new["destinations"] - {x for sid in new["sinks"][GATED] for x in cur["sinks"][GATED][sid]["destinations"]})
    return new


def gated_count(new):
    """Distinct new third-party items: new sinks, new destinations on existing sinks, new flows to existing sinks."""
    return len(new["sinks"][GATED]) + len(new["other_destinations"]) + len(new["gated_flows"])


def dest_label(d):
    return ", ".join(sorted(d["destinations"])) or d["name"]


def source_names(cur, ids):
    return ", ".join(sorted(cur["sources"].get(s, s) for s in ids))


def render(cur, new, has_base, gate, version):
    n_sinks = sum(len(v) for v in cur["sinks"].values())
    lines = [f"## PII data flow: {len(cur['sources'])} data element(s), {n_sinks} sink(s), "
             f"{len(cur['destinations'])} third-party destination(s), {len(cur['endpoints'])} collection point(s)", ""]
    if has_base:
        lines += [f"Compared with the default-branch baseline: {len(new['sources'])} new data element(s), "
                  f"{sum(len(v) for v in new['sinks'].values())} new sink(s), {len(new['destinations'])} new third-party destination(s), "
                  f"{len(new['flows'])} new flow(s).", ""]
        if gated_count(new):
            lines += ["**New third-party data flows** (review before merge" + ("; this fails the job" if gate else "") + "):", ""]
            for sid in sorted(new["sinks"][GATED]):
                d = cur["sinks"][GATED][sid]
                lines.append(f"- `{sid}` → {dest_label(d)}; carries {source_names(cur, d['sources'])}; at {', '.join(sorted(d['files'])[:3])}")
            for dest in new["other_destinations"]:
                lines.append(f"- new destination `{dest}` on an existing sink")
            for src, sid in new["gated_flows"]:
                lines.append(f"- `{cur['sources'].get(src, src)}` now reaches existing sink `{sid}` → {dest_label(cur['sinks'][GATED][sid])}")
            lines.append("")
        if new["sources"]:
            lines += ["New data elements: " + ", ".join(f"`{cur['sources'][s]}`" for s in sorted(new["sources"])), ""]
    else:
        lines += ["No baseline (first run on this branch, or no default-branch artefact yet): everything below is reported, nothing is diffed.", ""]

    def names(sid, cat):
        return ", ".join(sorted({dest_label(d) for d in cur["sinks"][cat].values() if sid in d["sources"]})) or "-"

    lines += ["| Data element | Stored | Logged | Shared with | Internal APIs |", "|---|---|---|---|---|"]
    for sid, name in sorted(cur["sources"].items(), key=lambda kv: kv[1]):
        lines.append(f"| {name} | {names(sid, 'storages')} | {names(sid, 'leakages')} | {names(sid, GATED)} | {names(sid, 'internal_apis')} |")
    for cat in CATEGORIES:
        if cur["sinks"][cat]:
            lines += ["", f"### {LABELS[cat]}", "", "| Sink | Destination | Data elements | Where |", "|---|---|---|---|"]
            for sid, d in sorted(cur["sinks"][cat].items()):
                mark = " **(new)**" if sid in new["sinks"][cat] else ""
                lines.append(f"| `{sid}`{mark} | {', '.join(sorted(d['destinations'])) or '-'} | {source_names(cur, d['sources'])} | {', '.join(sorted(d['files'])[:4]) or '-'} |")
    if cur["endpoints"]:
        lines += ["", "Collection points: " + ", ".join(f"`{e}`" for e in sorted(cur["endpoints"]))]
    lines += ["", f"privado core {version}; full report in the `privado-report` artefact. Flows feed the RoPA (#119) and the retention table (#120)."]
    return "\n".join(lines) + "\n"


def annotations(cur, new, gate):
    level = "error" if gate else "warning"
    out = []
    for sid in sorted(new["sinks"][GATED]):
        out.append(f"::{level} title=pii-dataflow::new third-party data flow {sid} to {dest_label(cur['sinks'][GATED][sid])}")
    for dest in new["other_destinations"]:
        out.append(f"::{level} title=pii-dataflow::new third-party destination {dest} on an existing sink")
    for src, sid in new["gated_flows"]:
        out.append(f"::{level} title=pii-dataflow::{cur['sources'].get(src, src)} now reaches third-party sink {sid}")
    return out


def as_json(cur, new, has_base):
    return {"sources": cur["sources"],
            "sinks": {c: {k: {"name": d["name"], "destinations": sorted(d["destinations"]), "sources": sorted(d["sources"]), "files": sorted(d["files"])}
                          for k, d in cur["sinks"][c].items()} for c in CATEGORIES},
            "destinations": sorted(cur["destinations"]), "endpoints": sorted(cur["endpoints"]),
            "new": {"sources": sorted(new["sources"]), "destinations": sorted(new["destinations"]),
                    "sinks": {c: sorted(v) for c, v in new["sinks"].items()}, "flows": sorted(new["flows"]),
                    "third_party_flows": [list(f) for f in new["gated_flows"]]},
            "baseline": has_base}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--baseline", default="")
    ap.add_argument("--fail-on-new-sinks", action="store_true")
    ap.add_argument("--allow-no-baseline", action="store_true", help="bootstrap: --fail-on-new-sinks passes without a baseline")
    ap.add_argument("--comment", default="")
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    try:
        data = load(args.report, "privado report")
        base_data = load(args.baseline, "baseline") if args.baseline else None
    except ReportError as exc:
        print(f"::error title=pii-dataflow::{exc}")
        return 1
    cur = extract(data)
    base = extract(base_data) if base_data else None
    new = diff(cur, base)
    count = gated_count(new)

    text = render(cur, new, bool(base), args.fail_on_new_sinks, data.get("privadoCoreVersion", "?"))
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    if args.comment:
        with open(args.comment, "w", encoding="utf-8") as fh:
            fh.write(MARKER + "\n" + text)
    for line in annotations(cur, new, args.fail_on_new_sinks):
        print(line)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"source-count={len(cur['sources'])}\nsink-count={sum(len(v) for v in cur['sinks'].values())}\nnew-third-party-count={count}\n")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(as_json(cur, new, bool(base)), fh, indent=1)
            fh.write("\n")
    if args.fail_on_new_sinks and not base and not args.allow_no_baseline:
        print("::error title=pii-dataflow::fail-on-new-sinks has no baseline to diff against, so new third-party flows cannot be ruled out; "
              "publish the default-branch baseline first, or set allow-missing-baseline for a one-off bootstrap run")
        return 1
    return 1 if (args.fail_on_new_sinks and count) else 0


if __name__ == "__main__":
    sys.exit(main())
