#!/usr/bin/env python3
"""DSAR export and erasure test harness (issue #122, plan Step 36 Standard).

Usage: harness.py --ropa ropa.yml --seed CMD --export CMD --erase CMD --out DIR
                  [--psql "psql $DATABASE_URL"] [--activities id,id] [--random-seed S]
                  [--timeout SECONDS]

Seeds a synthetic subject (and a bystander) through the consuming repo's
seed command, runs its export script and asserts the bundle holds every
subject identifier and no bystander value, runs its erase script and asserts
no row references the subject in any subject_keys table (delete) or that the
identifier is gone from the rows that stay (anonymise), that no column of
those tables still holds the subject's values (email, name, phone, and each
trail point's coordinates and timestamp, matched in the row's JSON form, so
numeric, timestamp and PostGIS geometry columns count), and that every
foreign key still holds. Writes out/subject.json, out/dsar-log.md and out/report.json.
Exit 1 on any failed assertion. subject_keys come from ropa.yml, read with
PyYAML (the composite's hash-locked venv); an entry the harness cannot use
is a failed assertion, never skipped. Table and column names are SQL
identifiers taken as written (`schema.table` allowed, case kept) and quoted.
"""

import argparse
import json
import os
import random
import shlex
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone

FIRST = ["Avery", "Blake", "Casey", "Devon", "Emery", "Finley", "Harper", "Jordan", "Kendall", "Morgan", "Reese", "Rowan"]
LAST = ["Testsubject", "Fixture", "Synthetic", "Placeholder", "Harness", "Sample"]


def subject_keys(path, activities):
    """([(activity, table, column, erase)], [problems]) from ropa.yml."""
    import yaml  # the composite's venv; imported here so --help works without it

    problems = []
    if not os.path.exists(path):
        return [], [f"{path} does not exist"]
    try:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except yaml.YAMLError as e:
        return [], [f"{path} is not valid YAML: {str(e).splitlines()[0]}"]
    acts = doc.get("activities") if isinstance(doc, dict) else None
    acts = [a for a in acts if isinstance(a, dict)] if isinstance(acts, list) else []
    known = {a.get("id") for a in acts}
    for missing in sorted(activities - known):
        problems.append(f"activity {missing} (from --activities) is not in {path}")
    keys = []
    for a in acts:
        act = a.get("id")
        if activities and act not in activities:
            continue
        entries = a.get("subject_keys") or []
        if not isinstance(entries, list):
            problems.append(f"{act}: subject_keys is not a list")
            continue
        for i, e in enumerate(entries):
            table, column, erase = (e.get("table"), e.get("column"), e.get("erase", "delete")) if isinstance(e, dict) else (None, None, None)
            if not (isinstance(table, str) and table and isinstance(column, str) and column and erase in ("delete", "anonymise")):
                problems.append(f"{act}: subject_keys[{i}] needs a table, a column and erase delete or anonymise: {e!r}")
                continue
            keys.append((act, table, column, erase))
    return keys, problems


def ident(name):
    """Quote a table (schema.table) or column name exactly as written."""
    return ".".join('"' + part.replace('"', '""') + '"' for part in name.split("."))


def make_subject(seed, avoid=None):
    """A synthetic person; with avoid, a bystander that shares no name, phone, tag or trail time with it."""
    rnd = random.Random(seed)
    if avoid:
        for _ in range(100):
            s = make_subject(f"{seed}-{rnd.random()}")
            if s["name"] != avoid["name"] and s["phone"] != avoid["phone"] and s["email"] != avoid["email"] \
                    and not {p[2] for p in s["trail"]} & {p[2] for p in avoid["trail"]}:
                return s
        raise RuntimeError("could not draw a bystander distinct from the subject")
    sid = str(uuid.UUID(int=rnd.getrandbits(128), version=4))
    first, last = rnd.choice(FIRST), rnd.choice(LAST)
    tag = rnd.randint(1000, 9999)
    # A random start, so the trail's timestamps identify this subject and not every seeded person.
    start = datetime(2026, 10, 1, 8, tzinfo=timezone.utc) + timedelta(seconds=rnd.randint(0, 30 * 86400))
    lon, lat = -123.12 + rnd.random() * 0.1, 49.26 + rnd.random() * 0.05
    trail = [[round(lon + i * 0.004, 5), round(lat + i * 0.002, 5), (start + timedelta(minutes=15 * i)).isoformat()] for i in range(4)]
    return {"id": sid, "email": f"{first.lower()}.{last.lower()}{tag}@example.com", "name": f"{first} {last}",
            "phone": f"+1 604 555 01{tag % 100:02d}", "trail": trail}


class Harness:
    def __init__(self, psql, out, timeout=600):
        self.psql = shlex.split(os.path.expandvars(psql))  # "psql $DATABASE_URL" works without a shell
        self.out = out
        self.log = []
        self.failed = 0
        self.timeout = timeout

    def check(self, ok, text):
        self.log.append(f"- {'PASS' if ok else 'FAIL'}: {text}")
        if not ok:
            self.failed += 1
            print(f"::error title=dsar::{text}")
        return ok

    def sql(self, query, *params):
        args = []
        for i, p in enumerate(params):
            args += ["-v", f"p{i}={p}"]
        # psql interpolates :'var' only in input read from a file or stdin, not in -c
        try:
            r = subprocess.run(self.psql + ["-At", "-q", "-v", "ON_ERROR_STOP=1", *args, "-f", "-"], input=query + "\n", capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise RuntimeError("psql did not answer in 120 s") from None
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else f"psql exit {r.returncode}")
        return r.stdout.strip()

    def run(self, cmd, env):
        try:
            r = subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], env={**os.environ, **env}, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {self.timeout} s"
        tail = (r.stdout + r.stderr).strip().splitlines()[-5:]
        return r.returncode, "\n".join(tail)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ropa", default="ropa.yml")
    ap.add_argument("--activities", default="")
    ap.add_argument("--seed", required=True)
    ap.add_argument("--export", required=True)
    ap.add_argument("--erase", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--psql", default="psql $DATABASE_URL")
    ap.add_argument("--random-seed", default="")
    ap.add_argument("--timeout", type=int, default=600, help="seconds each seed, export or erase command may run")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    h = Harness(args.psql, args.out, args.timeout)
    acts = {a.strip() for a in args.activities.split(",") if a.strip()}
    keys, problems = subject_keys(args.ropa, acts)
    for p in problems:
        h.check(False, p)
    h.check(bool(keys), f"ropa.yml declares subject_keys ({len(keys)} table/column pair(s))" if keys else "ropa.yml declares no subject_keys; the harness cannot know where the subject lives")

    seed = args.random_seed or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    subject = make_subject(seed + "-subject")
    bystander = make_subject(seed + "-bystander", avoid=subject)
    with open(os.path.join(args.out, "subject.json"), "w", encoding="utf-8") as fh:
        json.dump({"subject": subject, "bystander": bystander, "seed": seed}, fh, indent=1)

    def env_for(s):
        return {"SUBJECT_ID": s["id"], "SUBJECT_EMAIL": s["email"], "SUBJECT_NAME": s["name"], "SUBJECT_PHONE": s["phone"], "SUBJECT_TRAIL": json.dumps(s["trail"])}

    for who, s in (("subject", subject), ("bystander", bystander)):
        rc, tail = h.run(args.seed, env_for(s))
        h.check(rc == 0, f"seed-command inserted the {who}" + ("" if rc == 0 else f": exit {rc}: {tail}"))
    if h.failed:
        return finish(h, args)

    def refs(table, column, value):
        return int(h.sql(f"SELECT count(*) FROM {ident(table)} WHERE {ident(column)}::text = :'p0'", value))

    def holds(table, *values):  # rows whose JSON form holds every value: case-insensitive substrings, no LIKE wildcards
        # UTC, so timestamptz columns render as the seeded times; PostGIS geometry renders as GeoJSON coordinates.
        cond = " AND ".join(f"position(lower(:'p{i}') IN lower(to_jsonb(t)::text)) > 0" for i in range(len(values)))
        return int(h.sql(f"SET TIME ZONE 'UTC';\nSELECT count(*) FROM {ident(table)} t WHERE {cond}", *values))

    # presence before export, per subject_keys, for the subject and the bystander
    bystander_before = {}
    for act, table, column, _ in keys:
        try:
            n = refs(table, column, subject["id"])
            bystander_before[(table, column)] = refs(table, column, bystander["id"])
        except RuntimeError as e:
            h.check(False, f"{act}: {table}.{column}: cannot query ({e})")
            continue
        h.check(n > 0, f"{act}: {table}.{column} references the subject before export ({n} row(s))")

    # export
    bundle = os.path.join(args.out, "export")
    os.makedirs(bundle, exist_ok=True)
    rc, tail = h.run(f"{args.export} {shlex.quote(subject['id'])}", {"DSAR_OUT": bundle})
    h.check(rc == 0, "export script ran" + ("" if rc == 0 else f": exit {rc}: {tail}"))
    blob = ""
    for root, _, files in os.walk(bundle):
        for f in files:
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                blob += fh.read() + "\n"
    h.check(bool(blob.strip()), f"export bundle is not empty ({len(blob)} bytes)")
    for label, value in (("id", subject["id"]), ("email", subject["email"]), ("name", subject["name"]), ("phone", subject["phone"])):
        h.check(value in blob, f"export contains the subject's {label}")
    for i, (lon, lat, _) in enumerate(subject["trail"]):
        h.check(str(lon) in blob and str(lat) in blob, f"export contains trail point {i + 1}")
    for label, value in (("id", bystander["id"]), ("email", bystander["email"]), ("name", bystander["name"])):
        h.check(value not in blob, f"export does not contain the bystander's {label}")

    # rows in anonymise tables must stay; count them before the erase
    kept_before = {}
    for table in sorted({t for _, t, _, e in keys if e == "anonymise"}):
        try:
            kept_before[table] = int(h.sql(f"SELECT count(*) FROM {ident(table)}"))
        except RuntimeError as e:
            h.check(False, f"{table}: cannot count rows before erasure ({e})")

    # erase
    rc, tail = h.run(f"{args.erase} {shlex.quote(subject['id'])}", {})
    h.check(rc == 0, "erase script ran" + ("" if rc == 0 else f": exit {rc}: {tail}"))
    tables = sorted({t for _, t, _, _ in keys})
    for act, table, column, erase in keys:
        try:
            n = refs(table, column, subject["id"])
        except RuntimeError as e:
            h.check(False, f"{act}: {table}.{column}: cannot query after erasure ({e})")
            continue
        h.check(n == 0, f"{act}: {table}.{column} no longer references the subject ({erase})" if n == 0 else f"{act}: {table}.{column} still references the subject in {n} row(s)")
    for table, before in kept_before.items():
        try:
            after = int(h.sql(f"SELECT count(*) FROM {ident(table)}"))
        except RuntimeError as e:
            h.check(False, f"{table}: cannot count rows after erasure ({e})")
            continue
        h.check(after == before, f"{table}: anonymised, not deleted ({after} row(s) kept)" if after == before else f"{table}: erase anonymise expected the rows to stay, {before - after} of {before} were deleted")
    # Every seeded value: a point is its coordinates together (one alone can be a substring of another's),
    # a time without its offset (timestamp and timestamptz columns both render it).
    seeded = [("email", (subject["email"],)), ("name", (subject["name"],)), ("phone", (subject["phone"],))]
    for i, (lon, lat, at) in enumerate(subject["trail"]):
        seeded += [(f"trail point {i + 1}", (str(lon), str(lat))),
                   (f"trail time {i + 1}", (datetime.fromisoformat(at).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),))]
    for table in tables:
        for label, values in seeded:
            try:
                n = holds(table, *values)
            except RuntimeError as e:
                h.check(False, f"{table}: cannot search columns ({e})")
                break
            h.check(n == 0, f"{table}: no column still holds the subject's {label}" if n == 0 else f"{table}: {n} row(s) still hold the subject's {label}")
    # the bystander keeps every row it had in every subject_keys table
    for (table, column), before in sorted(bystander_before.items()):
        try:
            after = refs(table, column, bystander["id"])
        except RuntimeError as e:
            h.check(False, f"{table}.{column}: cannot count the bystander's rows after erasure ({e})")
            continue
        h.check(after == before, f"{table}.{column}: the bystander's {before} row(s) survived the erasure" if after == before else f"{table}.{column}: the bystander had {before} row(s), {after} after the erasure")

    # referential integrity over every single-column foreign key
    # regclass::text and quote_ident give names already quoted for SQL
    try:
        fks = json.loads(h.sql(
            "SELECT coalesce(json_agg(json_build_object('name', c.conname, 'child', c.conrelid::regclass::text, 'ccol', quote_ident(a.attname), "
            "'parent', c.confrelid::regclass::text, 'pcol', quote_ident(pa.attname))), '[]') FROM pg_constraint c "
            "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] "
            "JOIN pg_attribute pa ON pa.attrelid = c.confrelid AND pa.attnum = c.confkey[1] "
            "WHERE c.contype = 'f' AND array_length(c.conkey, 1) = 1 AND c.connamespace = 'public'::regnamespace") or "[]")
    except RuntimeError as e:
        fks = []
        h.check(False, f"cannot list foreign keys: {e}")
    for fk in fks:
        try:
            n = int(h.sql(f"SELECT count(*) FROM {fk['child']} c LEFT JOIN {fk['parent']} p ON c.{fk['ccol']} = p.{fk['pcol']} WHERE c.{fk['ccol']} IS NOT NULL AND p.{fk['pcol']} IS NULL"))
        except RuntimeError as e:
            h.check(False, f"foreign key {fk['name']}: cannot check ({e})")
            continue
        h.check(n == 0, f"foreign key {fk['name']} holds ({fk['child']}.{fk['ccol']} -> {fk['parent']}.{fk['pcol']})" if n == 0 else f"foreign key {fk['name']}: {n} orphan row(s)")
    return finish(h, args)


def finish(h, args):
    total = len(h.log)
    head = f"## DSAR test: {total - h.failed} of {total} assertion(s) passed" + (" (FAILED)" if h.failed else "")
    text = "\n".join([head, "", f"Run at {datetime.now(timezone.utc).isoformat(timespec='seconds')}; export bundle and this log are the evidence (retained 400 days).", ""] + h.log) + "\n"
    with open(os.path.join(args.out, "dsar-log.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"assertions={total}\nfailed={h.failed}\n")
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"assertions": total, "failed": h.failed, "log": h.log}, fh, indent=1)
        fh.write("\n")
    return 1 if h.failed else 0


if __name__ == "__main__":
    sys.exit(main())
