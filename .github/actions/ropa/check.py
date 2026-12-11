#!/usr/bin/env python3
"""RoPA as code: schema validation and completeness checks (issue #119).

Usage: check.py --ropa ropa.yml --schema policies/privacy/ropa.schema.json
                [--inventory inventory.json] [--privado report.json | privado.json]
                [--fail-on none|missing|all] [--comment comment.md] [--output report.json]

Runs in a virtualenv with PyYAML and jsonschema. Checks:
1. ropa.yml validates against the schema (always an error). An input path
   that is given but missing or not valid JSON is also always an error, so a
   typo never turns a check off.
2. Every inventory resource tagged data-class confidential or restricted
   appears in some activity's stores, as `stack:id` or as the bare `id`
   (a bare id covers that id in every stack; the check notes it when the id
   is in more than one stack) (missing row). An inventory without a
   `resources` list of objects, or a privado report without
   `sinks.third_parties` (report.json) or `dataFlow.third_parties`
   (privado.json), is an input error at every fail-on level.
3. Every third-party sink in the privado report matches some activity's
   sinks (missing processor). A sink name matches the full sink id, its last
   segment, a destination host, a parent domain of it (`sendgrid.com`), or
   the host's registrable label (`sendgrid` for api.sendgrid.com, `vendor`
   for api.vendor.com.au). Never a substring, and never a public suffix:
   `api`, `com`, `co.uk` or `com.au` match nothing.
4. Stores or sinks named in ropa.yml that the inventory or report does not
   know (orphan); an owner that is a placeholder (TBD, n/a). Placeholder
   purpose, lawful_basis and retention are already schema errors.
fail-on: none (report only), missing (2 and 3 and placeholders fail), all
(orphans fail too). Standard library plus the two packages.
"""

import argparse
import json
import os
import sys
from urllib.parse import urlparse

import tempfile
import yaml
from jsonschema import Draft202012Validator


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


MARKER = "<!-- ropa-check -->"
PLACEHOLDERS = {"", "tbd", "todo", "?", "-", "n/a", "none"}
# purpose, lawful_basis and retention placeholders are schema errors already (minLength, enum, pattern).
PLACEHOLDER_FIELDS = ("owner",)
SENSITIVE = ("confidential", "restricted")
API_SINK_PREFIX = "sinks.thirdparties.api."
# shortcut: common public-suffix labels, not the full Public Suffix List; private suffixes (github.io) are not
# known, so a bare name equal to one of those still matches. Upgrade to a PSL library if that matters.
SUFFIX_LABELS = {"com", "net", "org", "edu", "gov", "mil", "int", "co", "ac", "or", "ne", "go", "gob", "nic", "ltd", "plc",
                 "io", "info", "biz", "app", "dev"}


class InputError(Exception):
    pass


def load_json(path, what):
    if not os.path.exists(path):
        raise InputError(f"{what} {path} does not exist")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise InputError(f"{what} {path} is not valid JSON ({exc.__class__.__name__})") from None
    if not isinstance(data, dict):
        raise InputError(f"{what} {path} is not a JSON object")
    return data


def strings(value):
    """The string items of a list; anything else (null, a string, a mapping) is empty."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def privado_sinks(report):
    """{sink id: {destinations}} for third parties, from report.json (#99) or raw privado.json."""
    out = {}
    sinks = report.get("sinks")
    if isinstance(sinks, dict) and isinstance(sinks.get("third_parties"), dict):
        for sid, d in sinks["third_parties"].items():
            out[sid] = set(strings((d or {}).get("destinations")))
        return out
    for entry in (report.get("dataFlow") or {}).get("third_parties") or []:
        for sink in (entry or {}).get("sinks") or []:
            sid = (sink or {}).get("id")
            if sid:
                dests = [u.strip('"') for u in strings(sink.get("apiUrl"))] or strings(sink.get("domains"))
                out.setdefault(sid, set()).update(dests)
    return out


def host(dest):
    return ((urlparse(dest).hostname or dest) if "://" in dest else dest.split("/")[0]).lower()


def registrable_label(h):
    """`vendor` for api.vendor.com and api.vendor.com.au; "" when h is itself a public suffix (com, co.uk)."""
    labels = h.split(".")
    if len(labels) >= 2 and labels[-2] in SUFFIX_LABELS and len(labels[-1]) == 2:
        labels = labels[:-1]  # a two-part suffix: com.au, co.uk
    return labels[-2] if len(labels) >= 2 else ""


def sink_matches(name, sid, dests):
    n, s = name.lower(), sid.lower()
    if n in SUFFIX_LABELS or len(n) <= 2 or ("." in n and not registrable_label(n)):
        return n == s  # a public suffix (com, uk, co.uk) names no processor; only the full sink id counts
    api = s.startswith(API_SINK_PREFIX)
    if n == s or (not api and n == s.rsplit(".", 1)[-1]):
        return True
    hosts = {host(d) for d in dests} | ({s[len(API_SINK_PREFIX):]} if api else set())
    for h in hosts:
        # A dotted name matches the host or a parent domain; a bare name only the registrable label.
        if h == n or ("." in n and h.endswith("." + n)) or registrable_label(h) == n:
            return True
    return False


def input_shape_error(data, what, path):
    """Why a parsed inventory or privado report cannot be checked, or None."""
    if what == "inventory":
        res = data.get("resources")
        if not (isinstance(res, list) and all(isinstance(r, dict) for r in res)):
            return f"inventory {path} has no `resources` list of objects (docs/asset-inventory.schema.json)"
        return None
    sinks, flow = data.get("sinks"), data.get("dataFlow")
    if isinstance(sinks, dict) and isinstance(sinks.get("third_parties"), dict) and all(isinstance(d, dict) for d in sinks["third_parties"].values()):
        return None
    if isinstance(flow, dict) and isinstance(flow.get("third_parties"), list) and all(isinstance(e, dict) for e in flow["third_parties"]):
        return None
    return f"privado report {path} has neither `sinks.third_parties` (report.json) nor `dataFlow.third_parties` (privado.json)"


def load_ropa(path, schema, schema_errors):
    if not os.path.exists(path):
        schema_errors.append(f"{path} does not exist; copy docs/examples/ropa.yml and fill it in")
        return {}
    try:
        with open(_contained(path), encoding="utf-8") as fh:
            ropa = yaml.safe_load(fh) or {}
    except yaml.YAMLError as e:
        schema_errors.append(f"{path}: not valid YAML: {str(e).splitlines()[0]}")
        return {}
    if not isinstance(ropa, dict):
        schema_errors.append(f"{path}: must be a mapping with an activities list")
        return {}
    for err in sorted(Draft202012Validator(schema).iter_errors(ropa), key=lambda e: [str(p) for p in e.path]):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        schema_errors.append(f"{path}: {where}: {err.message}")
    return ropa


def check_inventory(inventory, activities, ropa_path, missing, orphans, warnings):
    resources = [r for r in inventory.get("resources") or [] if isinstance(r, dict)]
    sensitive = {}  # stack:id -> (id, class)
    by_id = {}
    for r in resources:
        rid = r.get("id")
        if not isinstance(rid, str) or not rid:
            warnings.append("an inventory resource has no id; skipped")
            continue
        key = f"{r.get('stack') or ''}:{rid}"
        by_id.setdefault(rid, set()).add(key)
        cls = str((r.get("tags") or {}).get("data-class") or "").lower()
        if cls in SENSITIVE:
            sensitive[key] = (rid, cls)
    keys = {k for ks in by_id.values() for k in ks}

    def covers(store):
        return by_id.get(store, set()) | ({store} & keys)

    declared = {s for a in activities for s in strings(a.get("stores"))}
    covered = set().union(*(covers(s) for s in declared)) if declared else set()
    for key, (rid, cls) in sorted(sensitive.items()):
        if key not in covered:
            missing.append(f"store {key} (data-class {cls}) has no activity in {ropa_path}")
    for s in sorted(declared):
        if not covers(s):
            orphans.append(f"store {s} is not in the inventory (renamed or removed?)")
        elif s in by_id and len(by_id[s]) > 1:
            warnings.append(f"store {s} is in {len(by_id[s])} stacks ({', '.join(sorted(by_id[s]))}); write stack:id to name one")
    for a in activities:
        for s in strings(a.get("stores")):
            hit = [sensitive[k] for k in covers(s) if k in sensitive]
            if hit and a.get("classification") == "internal":
                warnings.append(f"activity {a.get('id')}: classification internal but store {s} is data-class {hit[0][1]}")
    return len(sensitive)


def check_privado(report, activities, missing, orphans):
    declared = {s for a in activities for s in strings(a.get("sinks"))}
    matched = set()
    for sid, dests in sorted(privado_sinks(report).items()):
        names = [n for n in declared if sink_matches(n, sid, dests)]
        if names:
            matched.update(names)
        else:
            missing.append(f"third-party sink {sid} ({', '.join(sorted(host(d) for d in dests)) or 'no destination'}) is in the privado report but in no activity's sinks")
    for n in sorted(declared - matched):
        orphans.append(f"sink {n} matches no third-party sink in the privado report (processor no longer used?)")


def render(activities, n_sensitive, schema_errors, missing, orphans, warnings, fail_on):
    lines = [f"## RoPA check: {len(activities)} activit{'y' if len(activities) == 1 else 'ies'}, {n_sensitive} sensitive store(s) in the inventory, "
             f"{len(schema_errors)} schema error(s), {len(missing)} missing, {len(orphans)} orphan(s) (fail-on: {fail_on})", ""]
    if activities:
        lines += ["| Activity | Lawful basis | Classification | Stores | Processors | Retention | Owner |", "|---|---|---|---|---|---|---|"]
        for a in activities:
            lines.append(f"| `{a.get('id', '?')}` | {a.get('lawful_basis', '')} | {a.get('classification', '')} | {', '.join(strings(a.get('stores')))} | "
                         f"{', '.join(strings(a.get('sinks'))) or '-'} | {a.get('retention', '')} | {a.get('owner', '')} |")
    for title, items in (("Schema and input errors", schema_errors), ("Missing rows", missing), ("Orphaned references", orphans), ("Notes", warnings)):
        if items:
            lines += ["", f"### {title}", ""] + [f"- {i}" for i in items]
    lines += ["", "Field guide: docs/ropa.md (GDPR Art. 30 mapping). Stores come from the asset inventory (#115), processors from the privado data-flow report (#99)."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ropa", default="ropa.yml")
    ap.add_argument("--schema", required=True)
    ap.add_argument("--inventory", default="")
    ap.add_argument("--privado", default="")
    ap.add_argument("--fail-on", default="missing", choices=["none", "missing", "all"])
    ap.add_argument("--comment", default="")
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    schema_errors, missing, orphans, warnings = [], [], [], []

    def load(path, what):  # a given path that fails is an error, reported with the rest
        try:
            data = load_json(path, what) if path else None
        except InputError as exc:
            schema_errors.append(str(exc))
            return False
        problem = input_shape_error(data, what, path) if data is not None and what != "schema" else None
        if problem:
            schema_errors.append(problem)
            return False
        return data

    schema = load(args.schema, "schema")
    inventory = load(args.inventory, "inventory")
    report = load(args.privado, "privado report")
    ropa = load_ropa(args.ropa, schema, schema_errors) if isinstance(schema, dict) else {}
    activities = [a for a in ropa.get("activities") or [] if isinstance(a, dict)] if isinstance(ropa.get("activities"), list) else []

    for a in activities:
        for field in PLACEHOLDER_FIELDS:
            if str(a.get(field) or "").strip().lower() in PLACEHOLDERS:
                missing.append(f"activity {a.get('id', '?')}: {field} is empty or a placeholder")
        if strings(a.get("sinks")) and not strings(a.get("processor_dpa")):
            warnings.append(f"activity {a.get('id', '?')}: sinks declared but no processor_dpa")

    n_sensitive = 0
    if isinstance(inventory, dict):
        n_sensitive = check_inventory(inventory, activities, args.ropa, missing, orphans, warnings)
    elif inventory is None:
        warnings.append("no inventory given: store completeness not checked")
    if isinstance(report, dict):
        check_privado(report, activities, missing, orphans)
    elif report is None:
        warnings.append("no privado report given: processor completeness not checked")

    errors = list(schema_errors)
    if args.fail_on in ("missing", "all"):
        errors += missing
    if args.fail_on == "all":
        errors += orphans
    advisories = [m for m in missing + orphans if m not in errors] + warnings
    for e in errors:
        print(f"::error title=ropa::{e}")
    for w in advisories:
        print(f"::warning title=ropa::{w}")

    text = render(activities, n_sensitive, schema_errors, missing, orphans, warnings, args.fail_on)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    if args.comment:
        with open(args.comment, "w", encoding="utf-8") as fh:
            fh.write(MARKER + "\n" + text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"activity-count={len(activities)}\nmissing-count={len(missing)}\norphan-count={len(orphans)}\nerror-count={len(errors)}\n")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"activities": [a.get("id") for a in activities], "schema_errors": schema_errors, "missing": missing,
                       "orphans": orphans, "warnings": warnings, "errors": errors}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
