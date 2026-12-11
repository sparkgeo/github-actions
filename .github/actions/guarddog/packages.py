"""List the exact package versions a repository's lockfiles pin, optionally
only those added or changed against a base commit, and write one GuardDog
verify input per ecosystem (issue #229).

Standard library only, so it runs on the runner's python3 before GuardDog is
installed; when nothing changed the install is skipped.

Usage: packages.py --root DIR --out DIR [--base SHA] [--ecosystems pypi,npm,go]
Writes <out>/requirements.txt, <out>/package.json, <out>/go.mod (only for
ecosystems with packages), <out>/sources.json mapping "eco:name@version" to
the lockfile path that pinned it, and prints count=N for GITHUB_OUTPUT.
A second version of one name goes in a numbered file (npm-1/package.json,
pypi-1/requirements.txt, go-1/go.mod), because each verify input holds one
version per name. Repository code and git sources (workspace members,
git/file/link sources) are skipped and counted in skipped=N. Pins from a
private index or registry or a non-registry tarball URL are listed in
sources.json but kept out of the verify inputs, and their origin is written to
private.json: the gate reports them as unanalysed (blocking unless allowlisted)
rather than scanning a different public package of that name.
Requirements files are read with their -r/-c includes, resolved relative to
the including file and kept inside the repository.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import tomllib

LOCKFILES = {
    "pypi": [r"(^|/)requirements[^/]*\.txt$", r"(^|/)poetry\.lock$", r"(^|/)uv\.lock$"],
    "npm": [r"(^|/)package-lock\.json$", r"(^|/)pnpm-lock\.yaml$", r"(^|/)yarn\.lock$"],
    "go": [r"(^|/)go\.mod$"],
}
REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;\\#]+)")
GO_REQ = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)")


PIP_OPTION = re.compile(r"^\s*(-[rcif]|--[a-z-]+)(?:\s*=\s*|\s+)?(\S*)")
PIP_OPTIONS = {"-r": "include", "--requirement": "include", "-c": "include", "--constraint": "include",
               "-i": "index", "--index-url": "index", "--extra-index-url": "index",
               "-f": "index", "--find-links": "index", "--no-index": "index"}


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def public_pypi(url):
    return str(url).rstrip("/") in PYPI


def parse_requirements(path, read, seen=None):
    """{(name, version): (source, provenance)} for a requirements file and every -r/-c file it includes.

    read(path) returns a repository file's text. An include outside the
    repository, or one written as a URL or with a variable, stops the run: a
    partial package set must never pass as clean. A non-PyPI index, find-links
    or --no-index anywhere in the tree applies to every pin, as it does for pip.
    """
    top = seen is None
    seen = set() if top else seen
    seen.add(path)
    pins, indexes = {}, []
    for line in read(path).replace("\\\n", " ").splitlines():
        m = REQ_PIN.match(line)
        option = PIP_OPTION.match(line)
        kind = PIP_OPTIONS.get(option.group(1)) if option else None
        if m:
            pins.setdefault((m.group(1).lower(), m.group(3)), path)
        elif kind == "index":
            if option.group(1) == "--no-index" or not public_pypi(option.group(2)):
                indexes.append(f"{option.group(1)} {option.group(2)}".strip())
        elif kind == "include":
            value = option.group(2)
            target = os.path.normpath(os.path.join(os.path.dirname(path), value))
            if not value or "$" in value or "://" in value or os.path.isabs(value) or target.startswith(".."):
                sys.exit(f"::error file={path},title=malicious-package-check::cannot follow requirements include {line.strip()[:120]!r}; "
                         "use a path inside the repository so its packages are verified")
            if target not in seen:  # a cycle reads each file once
                sub, sub_indexes = parse_requirements(target, read, seen)
                for pin, src in sub.items():
                    pins.setdefault(pin, src)
                indexes += sub_indexes
        elif line.strip() and not line.lstrip().startswith(("#", "-")) and not line.startswith((" ", "\t")):
            UNPINNED.add(line.split("#")[0].strip()[:80])  # name>=x, a bare name, name @ URL: no exact version to verify
    if not top:
        return pins, indexes
    provenance = ", ".join(dict.fromkeys(indexes))
    return {pin: (src, provenance) for pin, src in pins.items()}


SKIPPED = set()
UNPINNED = set()
SKIPPED_FILES = set()  # placeholder for lockfiles skipped on purpose; none today
PYPI = ("https://pypi.org/simple", "https://pypi.python.org/simple")


# Parsers return {(name, version): provenance}: "" for the public registry, else
# where the artifact really comes from (PyPI or npm would serve a different package).
def parse_toml_lock(text):
    # poetry.lock and uv.lock: [[package]] name/version; skip the project itself
    # and path, git or URL sources; keep the index of a private-index package
    # (poetry `legacy`, uv `registry` not on pypi.org).
    out = {}
    for pkg in tomllib.loads(text).get("package", []):
        source = pkg.get("source", {})
        provenance = ""
        if isinstance(source, dict) and (source.get("type") == "legacy" or ("registry" in source and not public_pypi(source["registry"]))):
            provenance = str(source.get("url") or source.get("registry") or source.get("reference") or "private index")
        elif isinstance(source, dict) and (set(source) & {"editable", "virtual", "directory", "path", "git", "url"}
                                           or source.get("type") in {"directory", "file", "git", "url"}):
            SKIPPED.add(pkg.get("name", "?"))
            continue
        if "name" in pkg and "version" in pkg:
            out[(pkg["name"].lower(), pkg["version"])] = provenance
    return out


NPM_PUBLIC = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")


def npm_origin(resolved, label):
    """"" for the public registry, the URL for a private registry or tarball, None for git/file (skipped)."""
    if not resolved or resolved.startswith(NPM_PUBLIC):
        return ""
    if resolved.startswith(("https://", "http://")):
        return resolved.split("#")[0]
    SKIPPED.add(label)
    return None


def parse_package_lock_v1(deps, out):
    # lockfileVersion 1 (npm 6): nested "dependencies"; an alias keeps "npm:real@1" in "version".
    for name, pkg in (deps or {}).items():
        version = str(pkg.get("version", ""))
        if version.startswith("npm:"):
            name, version = split_name_version(version[4:])
        if version and not pkg.get("bundled") and re.match(r"^\d", version):
            origin = npm_origin(pkg.get("resolved", ""), name)
            if origin is not None:
                out[(name, version)] = origin
        parse_package_lock_v1(pkg.get("dependencies"), out)


def parse_package_lock(text):
    out = {}
    data = json.loads(text)
    if "packages" not in data:
        parse_package_lock_v1(data.get("dependencies"), out)
        return out
    for key, pkg in data["packages"].items():
        # "" is the project, a key outside node_modules/ a workspace member.
        if not key or "node_modules/" not in key or pkg.get("link") or "version" not in pkg:
            continue
        origin = npm_origin(pkg.get("resolved", ""), key)
        if origin is None:
            continue
        # An alias (node_modules/left-pad installed from evil-pkg) names the real package in "name".
        out[(pkg.get("name") or key.rsplit("node_modules/", 1)[-1], pkg["version"])] = origin
    return out


def split_name_version(spec):
    name, _, version = spec.rpartition("@")
    return name, version


def parse_pnpm_lock(text):
    # v6 keys are "/name@1.2.3", v9 keys "name@1.2.3"; a "(peer@x)" suffix is dropped.
    # A `resolution: {tarball: URL}` under a key is where that package really comes from.
    out, section, pin = {}, None, None
    for line in text.splitlines():
        if not line.startswith(" ") and line.endswith(":"):
            section = line[:-1]
            continue
        m = re.match(r"^  ['\"]?/?((?:@[^/@\s]+/)?[^@\s'\"]+@[^(\s'\":]+)", line)
        if section == "packages" and m:
            name, version = split_name_version(m.group(1))
            pin = (name, version) if name and re.match(r"^\d", version) else None
            if pin:
                out[pin] = ""
        tarball = re.match(r"^\s+resolution:.*\btarball:\s*['\"]?([^,}'\"\s]+)", line)
        if section == "packages" and pin and tarball:
            origin = npm_origin(tarball.group(1), "@".join(pin))
            if origin is None:
                out.pop(pin, None)
            else:
                out[pin] = origin
    return out


def yarn_name(descriptor):
    """The registry package a yarn.lock key resolves to, or None when no registry serves it.

    `left-pad@^1` and Berry `left-pad@npm:^1` are left-pad; an alias
    `left-pad@npm:evil-pkg@^1` is evil-pkg; workspace:, patch:, portal:,
    link:, file:, git and URL descriptors are skipped.
    """
    if "@" not in descriptor[1:]:
        return None
    at = descriptor.index("@", 1)
    name, rng = descriptor[:at], descriptor[at + 1:]
    if rng.startswith("npm:"):
        rng = rng[4:]
        if "@" in rng[1:]:  # alias: the real name precedes its own range
            return rng[: rng.index("@", 1)]
        return name
    if re.match(r"^(workspace|patch|portal|link|file|exec|git\+|git:|github:|https?:)", rng) or "/" in rng and not rng.startswith("@"):
        SKIPPED.add(descriptor)
        return None
    return name


def parse_yarn_lock(text):
    # Classic (v1) and Berry: an unindented key line names the package, the
    # indented version line under it pins it, and a classic `resolved` URL says
    # which registry served it.
    out, name, pin = {}, None, None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            first = line[:-1].split(",")[0].strip().strip('"')
            name, pin = yarn_name(first), None
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and name and name != "__metadata":
            pin = (name, m.group(1))
            out[pin] = ""
            name = None
        resolved = re.match(r'^\s+resolved:?\s+"?([^"\s]+)"?', line)
        if resolved and pin:
            origin = npm_origin(resolved.group(1), "@".join(pin))
            if origin is None:
                out.pop(pin, None)
            else:
                out[pin] = origin
    return out


GO_REPLACE = re.compile(r"^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>\s+(\S+)(?:\s+(v\S+))?\s*$")


def parse_go_mod(text):
    # require pins, with replace directives applied: GuardDog's go verify ignores
    # replace, so the module that is really built is listed here instead.
    requires, replaces, block = set(), {}, None
    for line in text.splitlines():
        stripped = line.split("//")[0].strip()
        if stripped in ("require (", "replace ("):
            block = stripped.split()[0]
            continue
        if block and stripped == ")":
            block = None
            continue
        if block == "replace" or stripped.startswith("replace "):
            m = GO_REPLACE.match(stripped)
            if m:
                replaces[m.group(1)] = (m.group(2), m.group(3))
            continue
        m = GO_REQ.match(stripped) if block == "require" or stripped.startswith("require ") else None
        if m:
            requires.add((m.group(1), m.group(2)))
    out = {pin: "" for pin in requires if pin[0] not in replaces}
    for old, (new, version) in replaces.items():
        if version:
            out[(new, version)] = ""
        else:
            SKIPPED.add(f"{old} => {new}")  # a local directory: repository code, not a registry module
    return out


PARSERS = {
    "poetry.lock": parse_toml_lock, "uv.lock": parse_toml_lock,
    "package-lock.json": parse_package_lock, "pnpm-lock.yaml": parse_pnpm_lock, "yarn.lock": parse_yarn_lock,
    "go.mod": parse_go_mod,
}


def pins_of(path, read):
    """{(name, version): (source, provenance)} for one lockfile; read(path) returns a repository file's text."""
    name = Path(path).name
    if name.startswith("requirements"):
        return parse_requirements(path, read)
    return {pin: (path, provenance) for pin, provenance in PARSERS[name](read(path)).items()}


def git(*args, check=True):
    done = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if check and done.returncode != 0:
        # No file list must never read as "no lockfile changed".
        sys.exit(f"::error title=malicious-package-check::git {args[2] if len(args) > 2 else ''} failed: {done.stderr.strip()[:300]}")
    return done


def collect(root, ecosystems, base):
    """{"eco:name@version": source path} to verify, and {key: provenance} for the private ones."""
    files = git("-C", str(root), "ls-files", "-z", "--full-name").stdout.split("\0")
    top = Path(git("-C", str(root), "rev-parse", "--show-toplevel").stdout.strip())

    def read(path):
        # Includes come from repository content: keep them inside the repository; a missing one fails the run.
        target = _contained(top / path, top)
        if not os.path.isfile(target):
            sys.exit(f"::error file={path},title=malicious-package-check::{path} is included but does not exist")
        return Path(target).read_text()

    def read_base(path):
        old = git("-C", str(root), "show", f"{base}:{path}", check=False)  # absent: a new file, nothing to subtract
        return old.stdout if old.returncode == 0 else ""

    found, private = {}, {}
    for eco in ecosystems:
        for path in files:
            if not any(re.search(p, path) for p in LOCKFILES[eco]):
                continue
            pins = pins_of(path, read)
            if not pins and read(path).strip() and path not in SKIPPED_FILES:
                # An unsupported format (pnpm v5, a requirements file with no == pins) must not pass as clean.
                print(f"::warning file={path},title=malicious-package-check::no pinned packages read from {path}; "
                      "format not supported or nothing pinned, so nothing in it was verified", file=sys.stderr)
            if base:
                old = pins_of(path, read_base)
                # A pin whose origin changed (moved to a private index) is new.
                pins = {pin: v for pin, v in pins.items() if pin not in old or old[pin][1] != v[1]}
            for (name, version), (source, provenance) in pins.items():
                key = f"{eco}:{name}@{version}"
                found.setdefault(key, source)
                if provenance:
                    private.setdefault(key, provenance)
    return found, private


INPUT = {"pypi": "requirements.txt", "npm": "package.json", "go": "go.mod"}


def render(eco, pairs):
    if eco == "pypi":
        return "".join(f"{n}=={v}\n" for n, v in pairs)
    if eco == "npm":
        return json.dumps({"name": "guarddog-verify", "version": "0.0.0", "dependencies": dict(pairs)}, indent=2)
    body = "".join(f"\t{n} {v}\n" for n, v in pairs)
    return f"module guarddog.verify\n\ngo 1.22\n\nrequire (\n{body})\n"


# Contract with action.yml and gate.py: keys are "<eco>:<name>@<version>"; the
# verify inputs are <eco> files that action.yml runs into results/<eco>-<n>.json,
# and gate.py takes the ecosystem from that file name (vsix.json carries its path).
def write_inputs(found, out, private):
    by_eco = {}
    for key in sorted(set(found) - set(private)):
        eco, spec = key.split(":", 1)
        by_eco.setdefault(eco, []).append(split_name_version(spec))
    for eco, pairs in by_eco.items():
        # One version per name per input file: the n-th version of a name goes in file n.
        files, seen = [], {}
        for n, v in pairs:
            i = seen[n] = seen.get(n, -1) + 1
            files.extend([] for _ in range(i + 1 - len(files)))
            files[i].append((n, v))
        for i, chunk in enumerate(files):
            target = out / INPUT[eco] if i == 0 else out / f"{eco}-{i}" / INPUT[eco]
            target.parent.mkdir(parents=True, exist_ok=True)
            Path(_contained(target, out)).write_text(render(eco, chunk))
    (out / "sources.json").write_text(json.dumps(found, indent=2, sort_keys=True))
    (out / "private.json").write_text(json.dumps(private, indent=2, sort_keys=True))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", required=True)
    ap.add_argument("--base", default="")
    ap.add_argument("--ecosystems", default="pypi,npm,go")
    args = ap.parse_args()
    ecosystems = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
    unknown = set(ecosystems) - set(LOCKFILES)
    if unknown:
        sys.exit(f"::error title=malicious-package-check::unsupported ecosystems: {', '.join(sorted(unknown))} (supported: pypi, npm, go)")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    found, private = collect(Path(args.root), ecosystems, args.base)
    write_inputs(found, out, private)
    print(f"count={len(found)}")
    print(f"skipped={len(SKIPPED)}")
    if UNPINNED:
        listed = ", ".join(sorted(UNPINNED)[:10]) + (" ..." if len(UNPINNED) > 10 else "")
        print(f"::warning title=malicious-package-check::{len(UNPINNED)} requirement line(s) pin no exact version, "
              f"so they were not verified; pin them with == to have them checked: {listed}", file=sys.stderr)
    if SKIPPED:
        listed = ", ".join(sorted(SKIPPED)[:10]) + (" ..." if len(SKIPPED) > 10 else "")
        print(f"::notice title=malicious-package-check::{len(SKIPPED)} lockfile entr(ies) not on a public registry were not verified: {listed}", file=sys.stderr)
    if private:
        listed = ", ".join(sorted(private)[:10]) + (" ..." if len(private) > 10 else "")
        print(f"::warning title=malicious-package-check::{len(private)} package(s) come from a private index, registry or "
              f"tarball URL GuardDog cannot read; the gate reports them as unanalysed: {listed}", file=sys.stderr)


if __name__ == "__main__":
    main()
