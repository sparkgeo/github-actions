"""Check the runtimes a repository runs on against endoflife.date (issue #230).

Detects product versions from .python-version, pyproject.toml requires-python,
.nvmrc, package.json engines.node, go.mod `go`, Dockerfile FROM tags and
.tool-versions (explicit --products wins for a product it names), looks up
each product's cycles at https://endoflife.date/api/<product>.json and
classifies each detected version: eol (past its end-of-life date), warn
(within --warn-days of it), ok, or unknown (product or cycle not found, or the
API unreachable with nothing cached).

Usage: eol.py --root DIR --out report.json [--products python:3.10,nodejs:20]
              [--warn-days 90] [--production true] [--cache DIR] [--today YYYY-MM-DD]
              [--api URL-template]
Responses are written to --cache and read back when the API is unreachable
(the API is in beta, so the check fails open). Prints eol-count, warn-count
and unknown-count for GITHUB_OUTPUT.
"""

import argparse
import datetime
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # older runner Python: read requires-python with a regex instead
    tomllib = None

# Docker image and asdf tool names whose endoflife.date product name differs;
# any other name is looked up as-is.
ALIASES = {"node": "nodejs", "golang": "go", "postgres": "postgresql", "mongo": "mongodb", "java": "eclipse-temurin"}
DOCKER_PRODUCTS = {"python", "node", "golang", "postgres", "redis", "nginx", "alpine", "ubuntu", "debian",
                   "ruby", "php", "mysql", "mariadb", "mongo", "eclipse-temurin", "rabbitmq", "elasticsearch"}
VERSION = re.compile(r"v?(\d+(?:\.\d+)*)")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "vendor"}
PRODUCT = re.compile(r"^[a-z0-9][a-z0-9._+-]*$")  # endoflife.date product names; also keeps the cache path inside --cache
RETRY_SECONDS = float(os.environ.get("EOL_RETRY_SECONDS", "5"))  # tests set 0
# One clause of a version range: an optional operator, then a version (PEP 440 or npm semver).
CLAUSE = re.compile(r"(<=|>=|==|~=|!=|<|>|\^|~|=)?\s*v?(\d+(?:\.\d+)*)")


def first_version(text):
    m = VERSION.search(text or "")
    return m.group(1) if m else None


def lower_bound(spec):
    # Lowest version a range allows: "<3.13,>=3.8" -> 3.8, ">=18 <21 || ^16" -> 16. Upper bounds and != are ignored.
    if not isinstance(spec, str):
        return None
    lows = [v for op, v in CLAUSE.findall(spec) if op not in ("<", "<=", "!=")]
    return min(lows, key=lambda v: tuple(int(x) for x in v.split(".")), default=None)


def prop(value):
    # Escape a workflow-command property (file=...), so a file name cannot end the annotation early.
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def valid(product, source):
    if PRODUCT.match(product) and ".." not in product:
        return True
    print(f"::warning title=eol-check::skipped product name {product!r} from {prop(str(source))}: not an endoflife.date name",
          file=sys.stderr)
    return False


def walk(root):
    # One pass over the tree; SKIP_DIRS are pruned, not walked and filtered.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def read(path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        print(f"::warning file={prop(os.path.relpath(path))},title=eol-check::cannot read ({err}); skipped", file=sys.stderr)
        return None


def manifest(path, loads):
    # A malformed manifest is a warning, not a crash: the rest of the tree is still checked.
    text = read(path)
    try:
        data = loads(text) if text else {}
    except ValueError as err:  # json.JSONDecodeError and tomllib.TOMLDecodeError are both ValueError
        print(f"::warning file={prop(os.path.relpath(path))},title=eol-check::cannot parse ({err}); skipped", file=sys.stderr)
        return {}
    return data if isinstance(data, dict) else {}


def requires_python(path):
    if tomllib:
        project = manifest(path, tomllib.loads).get("project")
        return project.get("requires-python") if isinstance(project, dict) else None
    m = re.search(r"^\s*requires-python\s*=\s*[\"']([^\"']*)", read(path) or "", re.MULTILINE)
    return m.group(1) if m else None


def detect(root):
    found = []  # (product, version, source)

    def add(product, version, path):
        if version and valid(product, path):
            # Relative to the working directory (the repository root in Actions), so annotations land on the file.
            found.append((ALIASES.get(product, product), version, os.path.relpath(path)))

    paths = list(walk(root))

    def files(match):
        return [p for p in paths if match(p.name)]

    for p in files(lambda n: n == ".python-version"):
        add("python", first_version(read(p)), p)
    for p in files(lambda n: n == "pyproject.toml"):
        add("python", lower_bound(requires_python(p)), p)
    for p in files(lambda n: n == ".nvmrc"):
        text = (read(p) or "").strip()
        add("nodejs", first_version(text) if re.match(r"^v?\d", text) else None, p)
    for p in files(lambda n: n == "package.json"):
        engines = manifest(p, json.loads).get("engines")
        add("nodejs", lower_bound(engines.get("node")) if isinstance(engines, dict) else None, p)
    for p in files(lambda n: n == "go.mod"):
        m = re.search(r"^go\s+(\d+\.\d+)", read(p) or "", re.MULTILINE)
        add("go", m.group(1) if m else None, p)
    for p in files(lambda n: n == "Dockerfile" or n.endswith(".Dockerfile") or n.startswith("Dockerfile.")):
        for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", read(p) or "", re.MULTILINE | re.IGNORECASE):
            image = m.group(1).split("@")[0]
            name, _, tag = image.rpartition(":") if ":" in image.split("/")[-1] else (image, "", "")
            base = name.split("/")[-1]
            if base in DOCKER_PRODUCTS and re.match(r"^\d", tag):
                add(base, first_version(tag), p)
    for p in files(lambda n: n == ".tool-versions"):
        for line in (read(p) or "").splitlines():
            parts = line.split("#")[0].split()
            if len(parts) >= 2 and re.match(r"^\d", parts[1]):
                add(parts[0], parts[1], p)
    return found


def cycles_of(body):
    # The API returns a list of cycle objects; anything else (an error page, a changed schema) is treated as no response.
    data = json.loads(body)
    if not isinstance(data, list) or not all(isinstance(c, dict) and "cycle" in c for c in data):
        raise ValueError("response is not a list of cycles")
    return data


def fetch(api, product, cache):
    cached = cache / f"{product}.json" if cache else None
    # Three tries: on a quarterly schedule the cache below has usually been evicted, so a transient error must not decide.
    for attempt in range(3):
        if attempt:
            time.sleep(RETRY_SECONDS * attempt)
        try:
            with urllib.request.urlopen(api.format(product), timeout=20) as resp:  # nosec B310 - https, or file:// in tests
                body = resp.read()
            data = cycles_of(body)
            if cached:
                cached.write_bytes(body)
            return data, "live"
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None, "unknown product"
            reason = f"HTTP {err.code}"
            if err.code != 429 and err.code < 500:
                break
        # OSError covers URLError, timeouts and resets; HTTPException covers IncompleteRead; ValueError covers bad JSON.
        except (OSError, http.client.HTTPException, ValueError) as err:
            reason = str(err) or type(err).__name__
    if cached and cached.is_file():
        try:
            data = cycles_of(cached.read_bytes())
        except (OSError, ValueError) as err:
            print(f"::warning title=eol-check::endoflife.date unreachable for {product} ({reason}) and the cached "
                  f"response is unreadable ({err}); skipped", file=sys.stderr)
            return None, "unreachable"
        print(f"::warning title=eol-check::endoflife.date unreachable for {product} ({reason}); using the cached response",
              file=sys.stderr)
        return data, "cached"
    print(f"::warning title=eol-check::endoflife.date unreachable for {product} ({reason}) and nothing cached; skipped",
          file=sys.stderr)
    return None, "unreachable"


def match_cycle(cycles, version):
    # Longest cycle that equals the version or prefixes it at a dot: 3.11.4 -> 3.11, 20.11.0 -> 20.
    hits = [c for c in cycles if version == str(c["cycle"]) or version.startswith(f"{c['cycle']}.")]
    return max(hits, key=lambda c: len(str(c["cycle"])), default=None)


def classify(cycle, today, warn_days):
    eol = cycle.get("eol")
    if eol is True:
        return "eol", None
    if not eol:
        return "ok", None
    date = datetime.date.fromisoformat(eol)
    if date <= today:
        return "eol", date
    return ("warn" if (date - today).days <= warn_days else "ok"), date


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", required=True)
    ap.add_argument("--products", default="")
    ap.add_argument("--warn-days", type=int, default=90)
    ap.add_argument("--production", default="true")
    ap.add_argument("--cache", default="")
    ap.add_argument("--today", default="")
    ap.add_argument("--api", default="https://endoflife.date/api/{}.json", help="URL template; tests use file://")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    today = datetime.date.fromisoformat(args.today) if args.today else datetime.datetime.now(datetime.timezone.utc).date()
    cache = Path(args.cache) if args.cache else None
    if cache:
        cache.mkdir(parents=True, exist_ok=True)

    explicit = []
    for pair in filter(None, (p.strip() for p in args.products.split(","))):
        product, _, version = pair.partition(":")
        if not version:
            sys.exit(f"::error title=eol-check::products entry '{pair}' must be product:version")
        if valid(product, "products input"):
            explicit.append((ALIASES.get(product, product), version, "products input"))
    named = {p for p, _, _ in explicit}
    entries = sorted(set(explicit + [d for d in detect(root) if d[0] not in named]))

    severity = "high" if args.production.lower() == "true" else "medium"
    responses, rows = {}, []
    for product, version, source in entries:
        if product not in responses:
            responses[product] = fetch(args.api, product, cache)
        cycles, origin = responses[product]
        cycle = match_cycle(cycles or [], version)
        if not cycle:
            status, date = "unknown", None
        else:
            status, date = classify(cycle, today, args.warn_days)
        latest = str(cycles[0]["cycle"]) if cycles else ""
        rows.append({"product": product, "version": version, "cycle": str(cycle["cycle"]) if cycle else "",
                     "source": source, "status": status, "eol": date.isoformat() if date else (cycle or {}).get("eol"),
                     "latest_cycle": latest, "severity": severity if status == "eol" else "",
                     "response": origin})
        where = "" if source == "products input" else f"file={prop(source)},"
        if status == "eol":
            when = f"on {date}" if date else "(endoflife.date gives no date)"
            print(f"::error {where}title=eol-check::{product} {version} reached end of life {when} "
                  f"({severity} finding); latest cycle is {latest}", file=sys.stderr)
        elif status == "warn":
            print(f"::warning {where}title=eol-check::{product} {version} reaches end of life on {date} "
                  f"(within {args.warn_days} days); latest cycle is {latest}", file=sys.stderr)

    Path(args.out).write_text(json.dumps(rows, indent=2))
    lines = [f"### End-of-life check ({today})", "",
             "| Product | Version | Cycle | End of life | Latest cycle | Status | Response | Source |",
             "|---|---|---|---|---|---|---|---|"]
    lines += [f"| {r['product']} | {r['version']} | {r['cycle'] or '-'} | {r['eol'] or '-'} | {r['latest_cycle'] or '-'} | "
              f"{r['status']}{' (' + r['severity'] + ')' if r['severity'] else ''} | {r['response']} | `{r['source']}` |"
              for r in rows]
    if not rows:
        lines.append("| - | - | - | - | - | nothing detected | - | - |")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines), file=sys.stderr)
    for status in ("eol", "warn", "unknown"):
        print(f"{status}-count={sum(r['status'] == status for r in rows)}")


if __name__ == "__main__":
    main()
