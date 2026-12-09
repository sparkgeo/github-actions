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
version per name. Entries no public registry serves (workspace members,
git/file/tarball/link sources, private indexes) are skipped and counted in
skipped=N, so the gate never scans a different public package of that name.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import tomllib

LOCKFILES = {
    "pypi": [r"(^|/)requirements[^/]*\.txt$", r"(^|/)poetry\.lock$", r"(^|/)uv\.lock$"],
    "npm": [r"(^|/)package-lock\.json$", r"(^|/)pnpm-lock\.yaml$", r"(^|/)yarn\.lock$"],
    "go": [r"(^|/)go\.mod$"],
}
REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;\\#]+)")
GO_REQ = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)")


def parse_requirements(text):
    out = set()
    for line in text.splitlines():
        m = REQ_PIN.match(line)
        if m:
            out.add((m.group(1).lower(), m.group(3)))
        elif line.strip() and not line.lstrip().startswith(("#", "-", "--hash")) and not line.startswith((" ", "\t")):
            UNPINNED.add(line.split("#")[0].strip()[:80])  # name>=x, a bare name, name @ URL: no exact version to verify
    return out


SKIPPED = set()
UNPINNED = set()
SKIPPED_FILES = set()  # placeholder for lockfiles skipped on purpose; none today
PYPI = ("https://pypi.org/simple", "https://pypi.python.org/simple")


def parse_toml_lock(text):
    # poetry.lock and uv.lock: [[package]] name/version; skip the project itself,
    # path, git or URL sources, and packages from a private index (poetry
    # `legacy`, uv `registry` not on pypi.org): PyPI would serve a different
    # package of the same name.
    out = set()
    for pkg in tomllib.loads(text).get("package", []):
        source = pkg.get("source", {})
        if isinstance(source, dict) and (set(source) & {"editable", "virtual", "directory", "path", "git", "url"}
                                         or source.get("type") in {"directory", "file", "git", "url", "legacy"}
                                         or ("registry" in source and not str(source["registry"]).rstrip("/").startswith(PYPI))):
            SKIPPED.add(pkg.get("name", "?"))
            continue
        if "name" in pkg and "version" in pkg:
            out.add((pkg["name"].lower(), pkg["version"]))
    return out


def npm_registry(pkg, label):
    resolved = pkg.get("resolved", "")
    if resolved and not resolved.startswith("https://registry.npmjs.org/"):
        SKIPPED.add(label)  # git, file, tarball URL or a private registry
        return False
    return True


def parse_package_lock_v1(deps, out):
    # lockfileVersion 1 (npm 6): nested "dependencies"; an alias keeps "npm:real@1" in "version".
    for name, pkg in (deps or {}).items():
        version = str(pkg.get("version", ""))
        if version.startswith("npm:"):
            name, version = split_name_version(version[4:])
        if version and not pkg.get("bundled") and npm_registry(pkg, name) and re.match(r"^\d", version):
            out.add((name, version))
        parse_package_lock_v1(pkg.get("dependencies"), out)


def parse_package_lock(text):
    out = set()
    data = json.loads(text)
    if "packages" not in data:
        parse_package_lock_v1(data.get("dependencies"), out)
        return out
    for key, pkg in data["packages"].items():
        # "" is the project, a key outside node_modules/ a workspace member.
        if not key or "node_modules/" not in key or pkg.get("link") or "version" not in pkg:
            continue
        if not npm_registry(pkg, key):
            continue
        # An alias (node_modules/left-pad installed from evil-pkg) names the real package in "name".
        out.add((pkg.get("name") or key.rsplit("node_modules/", 1)[-1], pkg["version"]))
    return out


def split_name_version(spec):
    name, _, version = spec.rpartition("@")
    return name, version


def parse_pnpm_lock(text):
    # v6 keys are "/name@1.2.3", v9 keys "name@1.2.3"; a "(peer@x)" suffix is dropped.
    out, section = set(), None
    for line in text.splitlines():
        if not line.startswith(" ") and line.endswith(":"):
            section = line[:-1]
            continue
        m = re.match(r"^  ['\"]?/?((?:@[^/@\s]+/)?[^@\s'\"]+@[^(\s'\":]+)", line)
        if section == "packages" and m:
            name, version = split_name_version(m.group(1))
            if name and re.match(r"^\d", version):
                out.add((name, version))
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
    # indented version line under it pins it.
    out, name = set(), None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            first = line[:-1].split(",")[0].strip().strip('"')
            name = yarn_name(first)
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and name and name != "__metadata":
            out.add((name, m.group(1)))
            name = None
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
    out = {pin for pin in requires if pin[0] not in replaces}
    for old, (new, version) in replaces.items():
        if version:
            out.add((new, version))
        else:
            SKIPPED.add(f"{old} => {new}")  # a local directory: repository code, not a registry module
    return out


PARSERS = {
    "requirements": parse_requirements, "poetry.lock": parse_toml_lock, "uv.lock": parse_toml_lock,
    "package-lock.json": parse_package_lock, "pnpm-lock.yaml": parse_pnpm_lock, "yarn.lock": parse_yarn_lock,
    "go.mod": parse_go_mod,
}


def parser_for(path):
    name = Path(path).name
    return PARSERS["requirements"] if name.startswith("requirements") else PARSERS[name]


def git(*args, check=True):
    done = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if check and done.returncode != 0:
        # No file list must never read as "no lockfile changed".
        sys.exit(f"::error title=malicious-package-check::git {args[2] if len(args) > 2 else ''} failed: {done.stderr.strip()[:300]}")
    return done


def collect(root, ecosystems, base):
    files = git("-C", str(root), "ls-files", "-z", "--full-name").stdout.split("\0")
    top = Path(git("-C", str(root), "rev-parse", "--show-toplevel").stdout.strip())
    found = {}
    for eco in ecosystems:
        for path in files:
            if not any(re.search(p, path) for p in LOCKFILES[eco]):
                continue
            text = (top / path).read_text()
            pins = parser_for(path)(text)
            if not pins and text.strip() and path not in SKIPPED_FILES:
                # An unsupported format (pnpm v5, a requirements file with no == pins) must not pass as clean.
                print(f"::warning file={path},title=malicious-package-check::no pinned packages read from {path}; "
                      "format not supported or nothing pinned, so nothing in it was verified", file=sys.stderr)
            if base:
                old = git("-C", str(root), "show", f"{base}:{path}", check=False)  # absent: a new lockfile
                pins -= parser_for(path)(old.stdout) if old.returncode == 0 else set()
            for name, version in pins:
                found.setdefault(f"{eco}:{name}@{version}", path)
    return found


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
def write_inputs(found, out):
    by_eco = {}
    for key in sorted(found):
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
            target.write_text(render(eco, chunk))
    (out / "sources.json").write_text(json.dumps(found, indent=2, sort_keys=True))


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
    found = collect(Path(args.root), ecosystems, args.base)
    write_inputs(found, out)
    print(f"count={len(found)}")
    print(f"skipped={len(SKIPPED)}")
    if UNPINNED:
        listed = ", ".join(sorted(UNPINNED)[:10]) + (" ..." if len(UNPINNED) > 10 else "")
        print(f"::warning title=malicious-package-check::{len(UNPINNED)} requirement line(s) pin no exact version, "
              f"so they were not verified; pin them with == to have them checked: {listed}", file=sys.stderr)
    if SKIPPED:
        listed = ", ".join(sorted(SKIPPED)[:10]) + (" ..." if len(SKIPPED) > 10 else "")
        print(f"::notice title=malicious-package-check::{len(SKIPPED)} lockfile entr(ies) not on a public registry were not verified: {listed}", file=sys.stderr)


if __name__ == "__main__":
    main()
