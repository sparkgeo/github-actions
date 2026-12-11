#!/usr/bin/env python3
"""Reputation check for dependencies added in a pull request (issue #111).

Usage: reputation.py --base-sha SHA --output findings.json --report report.md
                     [--ecosystems npm,pypi,go,cargo] [--min-scorecard N]
                     [--max-age-days N] [--fail-on-malicious true|false]
                     [--fail-on-unmaintained true|false]
                     [--exclude GLOBS] [--cache-dir DIR] [--offline] [--now ISO8601]

Diffs every lockfile changed between --base-sha and HEAD (git show for the
base side), takes the package@version pairs present only on the head side,
and asks deps.dev for each: OSV advisories (MAL-* means malicious), the source
repository and its OpenSSF Scorecard, and the package's latest release date.
Responses are cached one JSON per package@version under --cache-dir; with
--offline nothing is fetched and an uncached package is reported as such.

Gates: malicious blocks when --fail-on-malicious; a Scorecard overall score
below --min-scorecard blocks (0 disables). Abandonware (plan Step 3): a latest
release older than --max-age-days (default 365, "no release in 12 months") or
a Scorecard Maintained check of 0 on a *direct* dependency is a Medium finding
for the Step 25 queue, naming a replacement or an owned fork as the fix; it
blocks only with --fail-on-unmaintained. The same flags on a transitive
dependency are informational. Direct means named in the manifest beside the
lockfile (package.json, pyproject.toml, go.mod without // indirect,
Cargo.toml; every requirements*.txt entry); with no manifest the package is
treated as direct. An unknown package and a missing Scorecard only warn.

Exit codes: 0 no blocking package; 1 blocking package; 2 usage error.
Standard library only (needs 3.11 for tomllib); run with python3 -I.
"""

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

API = "https://api.deps.dev/v3"
CACHE_TTL_SECONDS = 24 * 3600  # a MAL-* advisory published after the first lookup shows up within a day
RETRIES = 3
WORKERS = 8  # parallel deps.dev lookups: a regenerated lockfile adds hundreds of packages
TITLE = "dependency-reputation"
CHECKS = ("Maintained", "Dangerous-Workflow", "Binary-Artifacts", "Signed-Releases")  # deps.dev carries no Vulnerabilities check
SYSTEMS = {"npm": "NPM", "pypi": "PYPI", "go": "GO", "cargo": "CARGO"}

# basename pattern -> ecosystem
LOCKFILES = [
    (re.compile(r"^package-lock\.json$"), "npm"), (re.compile(r"^pnpm-lock\.yaml$"), "npm"),
    (re.compile(r"^yarn\.lock$"), "npm"),
    (re.compile(r"^requirements[^/]*\.txt$"), "pypi"), (re.compile(r"^poetry\.lock$"), "pypi"),
    (re.compile(r"^uv\.lock$"), "pypi"),
    (re.compile(r"^go\.sum$"), "go"), (re.compile(r"^Cargo\.lock$"), "cargo"),
]


def esc(value):
    """Workflow-command message: names and paths come from the PR, so no raw newline may start a command."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(value):
    """Workflow-command property (file=...): also escape the separators."""
    return esc(value).replace(":", "%3A").replace(",", "%2C")


def cell(value):
    """Markdown table cell: lockfile content must not end the code span or the row."""
    return str(value).replace("`", "'").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def warn(msg):
    print(f"::warning title={TITLE}::{esc(msg)}")


def usage_error(msg):
    print(f"::error title={TITLE}::{esc(msg)}")
    return 2


def parse_ts(value):
    if not value:
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# --- lockfile parsers: text -> {(name, version)} ---------------------------
# A set of pairs, not a dict: a lockfile can hold one name at several versions
# (npm nesting, go.sum), and an added version must not hide behind an old one.

def parse_package_lock(text):
    data = json.loads(text)
    out = set()
    for key, pkg in data.get("packages", {}).items():
        if not key or pkg.get("link") or "version" not in pkg:
            continue
        # an npm alias ("x": "npm:real@1") keeps its real name in "name"
        out.add((pkg.get("name") or key.rsplit("node_modules/", 1)[-1], pkg["version"]))
    return out


PNPM = re.compile(r"^  '?/?((?:@[^/\s'@]+/)?[^@/\s']+)@([^'\s(:]+)")


def parse_pnpm_lock(text):
    out, in_packages = set(), False
    for line in text.splitlines():
        if re.match(r"^\w", line):
            in_packages = line.startswith("packages:")
            continue
        m = PNPM.match(line) if in_packages else None
        if m:
            out.add((m.group(1), m.group(2)))
    return out


YARN_HEADER = re.compile(r'^"?((?:@[^/@"\s,]+/)?[^@"\s,]+)@')
YARN_ALIAS = re.compile(r'^"?(?:@[^/@"\s,]+/)?[^@"\s,]+@npm:((?:@[^/@"\s,]+/)?[^@"\s,]+)@')  # x@npm:real@1
YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)')


def parse_yarn_lock(text):
    out, name = set(), None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            m = YARN_ALIAS.match(line) or YARN_HEADER.match(line)
            name = m.group(1) if m else None
            continue
        m = YARN_VERSION.match(line)
        if m and name:
            out.add((name, m.group(1)))
            name = None
    return out


REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)")  # pkg[extra]==1.0 too


def parse_requirements(text):
    out = set()
    for line in text.splitlines():
        m = REQ.match(line)
        if m:
            out.add((m.group(1).lower().replace("_", "-"), m.group(2)))
    return out


def parse_toml_packages(text):
    out = set()
    for pkg in tomllib.loads(text).get("package", []):
        if "name" in pkg and "version" in pkg:
            out.add((pkg["name"], pkg["version"]))
    return out


GOSUM = re.compile(r"^(\S+) (v\S+?) h1:")


def parse_go_sum(text):
    out = set()
    for line in text.splitlines():
        m = GOSUM.match(line)
        if m and not m.group(2).endswith("/go.mod"):
            out.add((m.group(1), m.group(2)))
    return out


PARSERS = {
    "package-lock.json": parse_package_lock, "pnpm-lock.yaml": parse_pnpm_lock, "yarn.lock": parse_yarn_lock,
    "poetry.lock": parse_toml_packages, "uv.lock": parse_toml_packages, "Cargo.lock": parse_toml_packages,
    "go.sum": parse_go_sum,
}


def parser_for(basename):
    return PARSERS.get(basename) or (parse_requirements if basename.endswith(".txt") else None)


def ecosystem_for(basename):
    for pattern, eco in LOCKFILES:
        if pattern.match(basename):
            return eco
    return None


def _pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def direct_names(lockfile, text_at_head):
    """Names declared directly in the manifest beside lockfile, or None when there is no manifest."""
    folder = os.path.dirname(lockfile) or "."
    base = os.path.basename(lockfile)
    eco = ecosystem_for(base)

    def read(name):
        p = Path(folder) / name
        return p.read_text(encoding="utf-8", errors="ignore") if p.is_file() else None

    try:
        if eco == "npm":
            text = read("package.json")
            if text is None:
                return None
            data = json.loads(text)
            return {k for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
                    for k in (data.get(sec) or {})}
        if eco == "pypi":
            if base.endswith(".txt"):
                return {n for n, _ in parse_requirements(text_at_head)}  # a requirements file is what someone asked for
            text = read("pyproject.toml")
            if text is None:
                return None
            data = tomllib.loads(text)
            proj = data.get("project", {})
            specs = list(proj.get("dependencies", []))
            for group in (proj.get("optional-dependencies") or {}).values():
                specs += group
            for group in (data.get("dependency-groups") or {}).values():
                specs += [g for g in group if isinstance(g, str)]
            names = {_pep503(re.split(r"[\s<>=!~;\[(]", spec.strip(), 1)[0]) for spec in specs if spec.strip()}
            poetry = data.get("tool", {}).get("poetry", {})
            names |= {_pep503(n) for n in (poetry.get("dependencies") or {}) if n.lower() != "python"}
            for group in (poetry.get("group") or {}).values():
                names |= {_pep503(n) for n in (group.get("dependencies") or {})}
            return names
        if eco == "go":
            text = read("go.mod")
            if text is None:
                return None
            names, block = set(), False
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("require ("):
                    block = True
                    continue
                if block and stripped == ")":
                    block = False
                    continue
                m = re.match(r"^(?:require\s+)?(\S+)\s+v\S+(.*)$", stripped) if (block or stripped.startswith("require ")) else None
                if m and "// indirect" not in m.group(2):
                    names.add(m.group(1))
            return names
        if eco == "cargo":
            text = read("Cargo.toml")
            if text is None:
                return None
            data = tomllib.loads(text)
            return {n for sec in ("dependencies", "dev-dependencies", "build-dependencies") for n in (data.get(sec) or {})}
    except (ValueError, tomllib.TOMLDecodeError) as exc:
        warn(f"{folder}: cannot read the manifest ({exc}); treating packages as direct")
    return None


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def excluded(path, patterns):
    """fnmatch where * crosses /, so **/x also matches x at the root."""
    return any(fnmatch.fnmatch(path, p) or (p.startswith("**/") and fnmatch.fnmatch(path, p[3:])) for p in patterns)


def added_packages(base_sha, ecosystems, exclude):
    """[(ecosystem, name, version, file, line, direct)] for packages only on the head side."""
    base_sha = git("merge-base", base_sha, "HEAD").strip()  # only what HEAD changed, not what the base gained
    changed = git("-c", "core.quotePath=false", "diff", "--name-only", "--diff-filter=ACMR", base_sha, "HEAD").splitlines()
    out = []
    for path in changed:
        base = os.path.basename(path)
        eco = ecosystem_for(base)
        if eco not in ecosystems or excluded(path, exclude):
            continue
        parse = parser_for(base)
        try:
            head_text = Path(path).read_text(encoding="utf-8", errors="ignore")
            try:
                base_text = git("show", f"{base_sha}:{path}")
            except subprocess.CalledProcessError:
                base_text = ""
            head_pkgs = parse(head_text)
            base_pkgs = parse(base_text) if base_text.strip() else set()
        except Exception as exc:  # malformed lockfile: report, keep going
            warn(f"{path}: cannot parse ({exc})")
            continue
        if head_text.strip() and not head_pkgs:
            warn(f"{path}: no packages found; lockfile format not supported, nothing checked")
        lines = head_text.splitlines()
        # an empty set is a workspace root that declares nothing itself: treat every package as direct
        declared = direct_names(path, head_text) or None
        for name, version in sorted(head_pkgs - base_pkgs):
            token = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(name) + r"(?![A-Za-z0-9_-])")
            hits = [i for i, l in enumerate(lines, 1) if token.search(l)]
            # the version sits on the name's line or the next one (TOML, yarn)
            line = next((i for i in hits if version in "\n".join(lines[i - 1:i + 1])), hits[0] if hits else 1)
            key = _pep503(name) if eco == "pypi" else name
            direct = True if declared is None else key in {(_pep503(d) if eco == "pypi" else d) for d in declared}
            out.append((eco, name, version, path, line, direct))
    return out


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


# --- deps.dev client with a file cache --------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # deps.dev answers directly: a redirect is an error, never followed


OPENER = urllib.request.build_opener(_NoRedirect)


def public_host(url):
    """Refuse a non-http(s) URL or a host that resolves to a private, loopback or link-local address."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise urllib.error.URLError(f"refused {parts.scheme or 'no'} scheme; deps.dev is reached over https")
    # shortcut: resolved here and again by urlopen, so DNS rebinding between the two is not caught; pin the address if the API URL ever becomes an input
    for info in socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP):
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise urllib.error.URLError(f"refused {parts.hostname}: resolves to non-public address {ip}")

class DepsDev:
    def __init__(self, cache_dir, offline, api=API):
        self.cache_dir = Path(cache_dir)
        self.offline = offline
        self.api = api
        self.projects = {}  # one project lookup per source repo per run

    def _get(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": "sparkgeo-github-actions dependency-reputation"})
        public_host(url)
        for attempt in range(RETRIES):
            try:
                with OPENER.open(req, timeout=30) as r:
                    return json.load(r)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
                if exc.code != 429 and exc.code < 500 or attempt == RETRIES - 1:
                    raise
            except urllib.error.URLError:
                if attempt == RETRIES - 1:
                    raise
            time.sleep(2 ** attempt)

    def lookup(self, system, name, version):
        """{version, project, latest_published_at} or {missing: true} or None when offline and uncached."""
        # name and version come from the PR's lockfile: encode both so neither
        # can carry a path separator, and never leave cache_dir.
        q = urllib.parse.quote
        path = self.cache_dir / system / f"{q(name, safe='')}@{q(version, safe='')}.json"
        if not path.resolve().is_relative_to(self.cache_dir.resolve()):
            return None
        fresh = path.is_file() and (self.offline or time.time() - path.stat().st_mtime < CACHE_TTL_SECONDS)
        if fresh:
            try:
                with open(path) as f:
                    return json.load(f)
            except ValueError:  # half-written or corrupt entry: fetch again
                if self.offline:
                    return None
        if self.offline:
            return None
        ver = self._get(f"{self.api}/systems/{system}/packages/{q(name, safe='')}/versions/{q(version, safe='')}")
        if ver is None:
            data = {"missing": True}
        else:
            project = None
            for rel in ver.get("relatedProjects", []):
                if rel.get("relationType") == "SOURCE_REPO":
                    pid = rel["projectKey"]["id"]
                    if pid not in self.projects:
                        self.projects[pid] = self._get(f"{self.api}/projects/{q(pid, safe='')}")
                    project = self.projects[pid]
                    break
            pkg = self._get(f"{self.api}/systems/{system}/packages/{q(name, safe='')}") or {}
            dates = [v.get("publishedAt") for v in pkg.get("versions", []) if v.get("publishedAt")]
            data = {"version": ver, "project": project, "latest_published_at": max(dates) if dates else None}
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)  # atomic: a parallel lookup or a killed run never leaves half a file
        return data


def assess(entry, data, args, now):
    """Fill one package record from a deps.dev cache record and apply the gates."""
    flags, blocking = [], False
    if data is None:
        flags.append("uncached")
    elif data.get("error"):
        # No answer means MAL-* cannot be ruled out: fail closed when that gate is on.
        flags.append("lookup-failed")
        blocking |= args.fail_on_malicious
    elif data.get("missing"):
        flags.append("unknown")
    else:
        ver, project = data["version"], data.get("project")
        entry["advisories"] = [a["id"] for a in ver.get("advisoryKeys", [])]
        entry["malicious"] = any(a.startswith("MAL-") for a in entry["advisories"])
        entry["published_at"] = ver.get("publishedAt")
        entry["last_release"] = data.get("latest_published_at")
        if project:
            entry["repository"] = project["projectKey"]["id"]
            sc = project.get("scorecard") or {}
            if sc:
                entry["score"] = sc.get("overallScore")
                entry["checks"] = {c["name"]: c["score"] for c in sc.get("checks", []) if c["name"] in CHECKS}
        if entry["malicious"]:
            flags.append("malicious")
            blocking |= args.fail_on_malicious
        if entry["score"] is None:
            flags.append("no-scorecard")
        elif args.min_scorecard > 0 and entry["score"] < args.min_scorecard:
            flags.append("low-score")
            blocking = True
        last = parse_ts(entry["last_release"])
        if last and (now - last).days > args.max_age_days:
            flags.append("stale")
        if entry["checks"].get("Maintained") == 0:
            flags.append("unmaintained")
        if entry["direct"] and ("stale" in flags or "unmaintained" in flags):
            entry["severity"] = "medium"
            entry["finding"] = "abandonware: name a replacement or an owned fork on the ticket (Step 3, Step 25 Medium)"
            blocking |= args.fail_on_unmaintained
    entry["flags"] = flags
    entry["blocking"] = blocking


def write_report(path, packages, args):
    blocking = sum(1 for p in packages if p["blocking"])
    lines = ["<!-- dependency-reputation -->"]
    if not packages:
        lines.append("## Dependency reputation: no dependencies added")
    else:
        medium = sum(1 for p in packages if p["severity"] == "medium")
        lines.append(f"## Dependency reputation: {len(packages)} added, {blocking} blocking, {medium} Medium finding(s)")
        lines.append("")
        lines.append("| Package | Version | Direct | Score | " + " | ".join(CHECKS) + " | Last release | Advisories | Flags | Finding | Source |")
        lines.append("|---|---|---|---|" + "---|" * len(CHECKS) + "---|---|---|---|---|")
        for p in packages:
            checks = " | ".join(str(p["checks"].get(c, "")) for c in CHECKS)
            last = (p["last_release"] or "")[:10]
            adv = ", ".join(p["advisories"]) or ""
            flags = ", ".join(("**blocking**: " if p["blocking"] else "") + f for f in p["flags"]) if p["flags"] else "ok"
            repo = p["repository"] or ""
            finding = "Medium: replace or fork" if p["severity"] == "medium" else ""
            lines.append(f"| `{cell(p['name'])}` | {cell(p['version'])} | {'yes' if p['direct'] else 'no'} | {'' if p['score'] is None else p['score']} | {checks} "
                         f"| {cell(last)} | {cell(adv)} | {cell(flags)} | {finding} | {cell(repo)} |")
    lines.append("")
    lines.append(f"Gates: fail-on-malicious `{str(args.fail_on_malicious).lower()}`, min-scorecard `{args.min_scorecard}`, "
                 f"max-age-days `{args.max_age_days}`, fail-on-unmaintained `{str(args.fail_on_unmaintained).lower()}`. "
                 "A stale or unmaintained direct dependency is a Medium finding (Step 25): name a replacement or an owned fork. "
                 "Data: deps.dev (OSV advisories, OpenSSF Scorecard).")
    text = "\n".join(lines) + "\n"
    with open(_contained(path), "w") as f:
        f.write(text)
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-sha", default="")
    ap.add_argument("--ecosystems", default="npm,pypi,go,cargo")
    ap.add_argument("--min-scorecard", type=float, default=0)
    ap.add_argument("--max-age-days", type=int, default=365)
    ap.add_argument("--fail-on-malicious", default="true")
    ap.add_argument("--fail-on-unmaintained", default="false")
    ap.add_argument("--exclude", default="**/tests/**,**/test/**,**/fixtures/**",
                    help="comma-separated globs of lockfile paths to ignore")
    ap.add_argument("--cache-dir", default="deps-dev-cache")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--api-url", default=API, help=argparse.SUPPRESS)  # tests point this at a dead port
    ap.add_argument("--now", help="override the clock (ISO 8601 Z), for tests")
    ap.add_argument("--output", required=True)
    ap.add_argument("--report", required=True)
    args = ap.parse_args()
    args.fail_on_malicious = str(args.fail_on_malicious).lower() == "true"
    args.fail_on_unmaintained = str(args.fail_on_unmaintained).lower() == "true"

    ecosystems = {e.strip().lower() for e in args.ecosystems.split(",") if e.strip()}
    bad = ecosystems - set(SYSTEMS)
    if bad:
        return usage_error(f"unsupported ecosystem {', '.join(sorted(bad))}; use {', '.join(SYSTEMS)}")
    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc)

    packages = []
    if not args.base_sha:
        print(f"::notice title={TITLE}::no base commit given (not a pull request?); nothing to diff")
    else:
        client = DepsDev(args.cache_dir, args.offline, args.api_url)
        exclude = [x.strip() for x in args.exclude.split(",") if x.strip()]
        added = added_packages(args.base_sha, ecosystems, exclude)

        def fetch(item):
            eco, name, version = item[:3]
            try:
                return client.lookup(SYSTEMS[eco], name, version)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                warn(f"deps.dev lookup failed for {name}@{version}: {exc}")
                return {"error": str(exc)}

        with ThreadPoolExecutor(WORKERS) as pool:
            results = list(pool.map(fetch, added))
        for (eco, name, version, path, line, direct), data in zip(added, results):
            entry = {"system": SYSTEMS[eco], "name": name, "version": version, "file": path, "line": line,
                     "direct": direct, "severity": None, "finding": None,
                     "repository": None, "score": None, "checks": {}, "advisories": [], "malicious": False,
                     "published_at": None, "last_release": None}
            assess(entry, data, args, now)
            packages.append(entry)

    for p in packages:
        if not p["flags"]:
            continue
        # transitive abandonware is informational; everything else warns or blocks
        quiet = set(p["flags"]) <= {"stale", "unmaintained"} and not p["direct"]
        level = "error" if p["blocking"] else "notice" if quiet else "warning"
        title = TITLE + (" (Medium)" if p["severity"] == "medium" else "")
        print(f"::{level} file={esc_prop(p['file'])},line={p['line']},title={title}::" + esc(
              f"{p['name']}@{p['version']} {', '.join(p['flags'])}" + (f" (score {p['score']})" if p["score"] is not None else "")
              + (f"; {p['finding']}" if p["finding"] else "") + ("" if p["direct"] else "; transitive")))

    blocking = sum(1 for p in packages if p["blocking"])
    medium = sum(1 for p in packages if p["severity"] == "medium")
    with open(args.output, "w") as f:
        json.dump({"added_count": len(packages), "blocking_count": blocking, "medium_count": medium, "packages": packages}, f, indent=1)
        f.write("\n")
    report = write_report(args.report, packages, args)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"added-count={len(packages)}\nblocking-count={blocking}\nmedium-count={medium}\nreport-path={args.report}\n")
    print(f"{TITLE}: {len(packages)} added, {blocking} blocking, {medium} Medium")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
