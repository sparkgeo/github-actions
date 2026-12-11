#!/usr/bin/env python3
"""MCP server and skill allowlist, lockfile and finding gate (issue #103).

Usage: check.py --root DIR --allowlist FILE --precheck CONFIG,CONFIG
       check.py --root DIR --inspect inspect.json --allowlist FILE
                [--lock .mcp-scan.lock] [--write-lock] [--skills GLOB,GLOB]
                [--scan scan.json --fail-on high|medium|low] [--output report.json]

--precheck reads the MCP configuration files themselves, before the scanner
starts anything, and applies rule 1 without the reported version: a server
that is not on the allowlist, or not at its pinned command line or URL, is
never started. A file that is not plain JSON fails closed.

inspect.json is the output of `snyk-agent-scan inspect --json` over the
repository's MCP configuration files: the declared servers and, for each one
the scanner could reach, its tool, prompt and resource descriptions. The
checks, in order:

1. Every declared server has an allowlist entry with the same name; the
   declared command line (stdio, shell-quoted) or URL (remote) equals the
   pinned one, and so do its env, cwd and headers (absent on both sides, or
   equal); a server declaring both url and command is an error; the entry
   carries a version (the package or release); a package-runner command
   (npx, uvx, pipx, docker, bunx, pnpm dlx, yarn dlx, bun x, uv tool run)
   names it as @V, ==V or :V; when the entry also pins server-version, the
   version the server reports equals it. Otherwise: unknown or unpinned
   server, error.
2. The sha256 of the server's instructions and its tool, prompt and resource
   descriptions equals the hash recorded in the lockfile and in the allowlist
   entry. A changed hash is an error until both are updated in the same PR
   (re-review on update). A server the scanner could not reach is an error:
   its hash cannot be verified.
3. Every skill or plugin manifest matching --skills has an allowlist entry
   by path and its hash equals the lockfile and allowlist hashes. A matched
   directory (a skill folder) is hashed as a tree: every file's path and
   content, so scripts next to SKILL.md are pinned too.
4. With --scan, a `snyk-agent-scan scan --json` response: any risk score at
   or above the --fail-on band (FAIL_ON) is an error, and so is a missing
   response or an error in it (the analysis did not run, so nothing was
   checked).

--write-lock rewrites the lockfile from the observed hashes before the
comparison, so the only remaining errors are allowlist ones. A server the
scanner could not reach keeps its previously locked hash. Standard
library only; run with python3 -I (3.11+).
"""

import argparse
import glob
import hashlib
import json
import os
import shlex
import sys
import tempfile

FAIL_ON = {"low": 1, "medium": 300, "high": 600}  # of 1000
PACKAGE_RUNNERS = {"npx", "uvx", "pipx", "docker", "bunx", "pnpx"}
# Two-word runners: the first word, then the subcommand that fetches a package.
PACKAGE_SUBCOMMANDS = {"pnpm": {"dlx"}, "yarn": {"dlx"}, "bun": {"x"}, "uv": {"tool"}, "podman": {"run"}}
PINNED_FIELDS = ("env", "cwd", "headers")
HASHED = ("tools", "prompts", "resources", "resource_templates")
ALLOWLIST_VERSION = 1


def strip_none(obj):
    if isinstance(obj, dict):
        return {k: strip_none(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [strip_none(v) for v in obj]
    return obj


def digest(obj):
    return "sha256:" + hashlib.sha256(json.dumps(strip_none(obj), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def file_digest(path):
    # A skill file symlinked out of the checkout must not be read.
    with open(_contained(path), "rb") as fh:
        return "sha256:" + hashlib.sha256(fh.read()).hexdigest()


def tree_digest(root):
    """Hash a directory: every file's relative path and content hash."""
    files = {}
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for n in names:
            full = os.path.join(base, n)
            files[os.path.relpath(full, root).replace(os.sep, "/")] = file_digest(full)
    return digest(files)


def signature_digest(sig):
    # instructions reach the model context like tool descriptions do; a None
    # value is stripped, so servers without instructions keep their hash.
    return digest({"instructions": (sig.get("metadata") or {}).get("instructions"), **{k: sig.get(k) for k in HASHED}})


def band_of(score):
    return next((b for b in ("high", "medium", "low") if score >= FAIL_ON[b]), None)


def esc(text):
    """Escape a workflow-command message (%, CR, LF), so text from a config or
    a scan response cannot end the annotation and start another command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def load_json(path, default):
    if not path or not os.path.exists(path):
        return default
    with open(path) as fh:
        return json.load(fh)


def rel_path(path, root):
    """One spelling per config file, so ./.mcp.json and .mcp.json share lock keys."""
    rel = os.path.relpath(path, root) if os.path.isabs(path) else path
    return os.path.normpath(rel).replace(os.sep, "/")


def label(key):
    return f"{key[0]}::{key[1]}"


def declared(server):
    """The pinned identity of a declared server: its URL, or its command line
    shell-quoted so ["a b"] and ["a", "b"] differ."""
    if "url" in server:
        return "url", server["url"]
    return "command", shlex.join([server.get("command", "")] + [str(a) for a in server.get("args") or []])


def runner(value):
    """The package runner a command line goes through, or None."""
    words = shlex.split(value)
    if not words:
        return None
    first = os.path.basename(words[0])
    if first in PACKAGE_RUNNERS:
        return first
    if len(words) > 1 and words[1] in PACKAGE_SUBCOMMANDS.get(first, ()):
        return f"{first} {words[1]}"
    return None


def names_version(value, version):
    return any(w.endswith(("@" + version, "==" + version, ":" + version)) for w in shlex.split(value))


def check_server_entry(where, name, server, meta, entry, errors):
    """Rule 1. meta is the server's InitializeResult, or None before it ran."""
    if entry is None:
        errors.append((where, f"server \"{name}\" is not on the allowlist; add a reviewed entry or remove it"))
        return
    if "url" in server and "command" in server:
        errors.append((where, f"\"{name}\" declares both url and command; declare one"))
    kind, value = declared(server)
    for field in PINNED_FIELDS:
        if (server.get(field) or None) != (entry.get(field) or None):
            errors.append((where, f"\"{name}\" declares {field} {json.dumps(server.get(field))} but the allowlist pins {json.dumps(entry.get(field))}"))
    pinned = entry.get(kind)
    if not pinned:
        errors.append((where, f"allowlist entry \"{name}\" has no \"{kind}\" to pin; add it"))
    elif pinned != value:
        errors.append((where, f"\"{name}\" declares {kind} \"{value}\" but the allowlist pins \"{pinned}\""))
    version = str(entry.get("version") or "").strip()
    if not version:
        errors.append((where, f"allowlist entry \"{name}\" has no pinned version"))
        return
    via = runner(value) if kind == "command" else None
    if via and not names_version(value, version):
        errors.append((where, f"\"{name}\" runs through {via} without the pinned version {version} in the command"))
    # serverInfo.version is self-reported and often differs from the package
    # version, so it is compared only when the entry pins it separately.
    want = str(entry.get("server-version") or "").strip()
    reported = ((meta or {}).get("serverInfo") or {}).get("version")
    if want and reported and str(reported) != want:
        errors.append((where, f"\"{name}\" reports version {reported}, allowlist pins server-version {want}"))


def check_hash(where, observed, lock_hash, entry, lock_name, errors):
    allow_hash = (entry or {}).get("hash")
    if lock_hash is None:
        errors.append((where, f"not in {lock_name}; run the check with update-lock after review"))
    elif lock_hash != observed:
        errors.append((where, f"descriptions changed ({observed} != locked {lock_hash}); re-review, then update {lock_name} and the allowlist entry in the same PR"))
    if entry is None:
        return  # already reported as not on the allowlist
    if allow_hash is None:
        errors.append((where, "allowlist entry has no hash"))
    elif allow_hash != observed:
        errors.append((where, f"allowlist hash {allow_hash} differs from observed {observed}"))


def load_allowlist(path, errors):
    allow = load_json(path, {})
    if allow.get("version", ALLOWLIST_VERSION) != ALLOWLIST_VERSION:
        errors.append((path, f"allowlist version {allow.get('version')} is not supported (expected {ALLOWLIST_VERSION})"))
    by = {}
    for field, kind in (("name", "servers"), ("path", "skills")):
        by[kind] = {}
        for e in allow.get(kind, []):
            if e.get(field) in by[kind]:
                errors.append((path, f"allowlist lists {kind[:-1]} \"{e.get(field)}\" twice; keep one entry per {field}"))
            by[kind][e.get(field)] = e
    return by["servers"], by["skills"]


def config_servers(path):
    """Declared servers of one MCP configuration file, in the shape the scanner
    reports them. Raises ValueError for a file this cannot read."""
    try:
        with open(_contained(path)) as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read as plain JSON ({exc}); comments and trailing commas are not supported") from exc
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    # mcpServers: Claude Code, Cursor, Gemini; servers: VS Code; mcp: opencode.
    for block_name in ("mcpServers", "servers", "mcp"):
        block = data.get(block_name)
        if block is None:
            continue
        if not isinstance(block, dict):
            raise ValueError(f"\"{block_name}\" is not an object")
        for name, server in block.items():
            if not isinstance(server, dict):
                raise ValueError(f"server \"{name}\" is not an object")
            if isinstance(server.get("command"), list):  # opencode: command is argv
                server = {**server, "command": (server["command"] or [""])[0], "args": server["command"][1:]}
            if "environment" in server and "env" not in server:  # opencode: environment is env
                server = {**{k: v for k, v in server.items() if k != "environment"}, "env": server["environment"]}
            yield name, server


def precheck(configs, root, allow_servers, errors):
    count = 0
    for path in configs:
        rel = rel_path(path, root)
        try:
            for name, server in config_servers(os.path.join(root, path)):
                count += 1
                check_server_entry(label((rel, name)), name, server, None, allow_servers.get(name), errors)
        except ValueError as exc:
            errors.append((rel, f"{exc}; nothing in it was started"))
    return count


def collect_servers(inspect, root, allow_servers, errors):
    """Rule 1 with the reported version, and the observed hash per server
    ((config, name) -> hash, or None when the server could not be read)."""
    servers = {}
    for path, result in (inspect or {}).items():
        rel = rel_path(path, root)
        if result.get("error"):
            errors.append((rel, result["error"].get("message")))
        for s in result.get("servers", []):
            key = (rel, s["name"])
            sig = s.get("signature") or {}
            check_server_entry(label(key), s["name"], s.get("server") or {}, sig.get("metadata"), allow_servers.get(s["name"]), errors)
            if s.get("error") or not s.get("signature"):
                errors.append((label(key), f"could not read its tool descriptions ({(s.get('error') or {}).get('message', 'no signature')}); hash not verified"))
                servers[key] = None
            else:
                servers[key] = signature_digest(sig)
    return servers


def collect_skills(patterns, root, allow_skills, errors):
    skills = {}
    for pattern in [p.strip() for p in patterns.split(",") if p.strip()]:
        for hit in sorted(glob.glob(pattern, root_dir=root, recursive=True, include_hidden=True)):
            full = os.path.join(root, hit)
            if not (os.path.isfile(full) or os.path.isdir(full)):
                continue
            rel = hit.replace(os.sep, "/").rstrip("/")
            skills[rel] = file_digest(full) if os.path.isfile(full) else tree_digest(full)
            if rel not in allow_skills:
                errors.append((rel, "skill is not on the allowlist; add a reviewed entry or remove it"))
    return skills


def write_lock(lock_path, lock, servers, skills):
    old = lock.get("servers", {})
    named = {label(k): v for k, v in servers.items()}
    lock = {"version": 1,
            "servers": {k: v or old[k] for k, v in named.items() if v or k in old},
            "skills": skills}
    with open(_contained(lock_path), "w") as fh:
        json.dump(lock, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return lock


def compare_with_lock(lock, lock_name, servers, skills, allow_servers, allow_skills, errors):
    locked_servers, locked_skills = lock.get("servers", {}), lock.get("skills", {})
    for key, observed in servers.items():
        if observed:
            check_hash(label(key), observed, locked_servers.get(label(key)), allow_servers.get(key[1]), lock_name, errors)
    for rel, observed in skills.items():
        check_hash(rel, observed, locked_skills.get(rel), allow_skills.get(rel), lock_name, errors)
    for name in sorted(set(locked_servers) - {label(k) for k in servers}):
        errors.append((name, f"in {lock_name} but no longer declared; remove the stale lock entry"))
    for rel in sorted(set(locked_skills) - set(skills)):
        errors.append((rel, f"in {lock_name} but the file is gone; remove the stale lock entry"))


def scan_findings(scan_path, threshold, have_items, errors):
    """Rule 4: (item, risk, score, band, evidence) per scored risk."""
    findings = []
    scan = load_json(scan_path, {}) or {}
    if have_items and not scan.get("scan_path_responses"):
        errors.append((scan_path, "no analysis response; the Snyk scan did not run, so nothing was checked"))
    for path in scan.get("scan_path_responses", []):
        if path.get("error"):
            errors.append((path.get("path"), f"analysis failed: {path['error']}"))
        for kind in ("server_risks", "skill_risks"):
            for item in path.get(kind, []):
                where = f"{path.get('path')}::{item.get('name')}"
                if item.get("error"):
                    errors.append((where, f"analysis failed: {item['error']}"))
                for risk, score in (item.get("risk_indexes") or {}).items():
                    band = band_of((score or {}).get("score", 0))
                    if not band:
                        continue
                    findings.append((item.get("name"), risk, score["score"], band, score.get("evidence", "")))
                    if score["score"] >= threshold:
                        errors.append((where, f"{risk} score {score['score']}/1000 ({band}): {score.get('evidence', '')}"))
    return findings


def report(servers, skills, findings, errors, output):
    lines = [f"{w}: {m}" for w, m in errors]
    for line in lines:
        print(f"::error title=mcp-scan::{esc(line)}")
    failing = {w for w, _ in errors}
    items = [(label(k), v) for k, v in servers.items()] + list(skills.items())
    summary = [f"## MCP scan: {len(servers)} server(s), {len(skills)} skill file(s), {len(findings)} finding(s), {len(errors)} error(s)", ""]
    if items:
        summary += ["| Item | Hash | Status |", "|---|---|---|"]
        summary += [f"| `{cell(k)}` | `{(v or 'unverified')[:19]}` | {'**error**' if k in failing else 'ok'} |" for k, v in items]
    if findings:
        summary += ["", "### Analysis findings", "", "| Item | Risk | Score | Band |", "|---|---|---|---|"]
        summary += [f"| {cell(n)} | {cell(r)} | {s} | {b} |" for n, r, s, b, _ in findings]
    if errors:
        summary += ["", "### Errors", ""] + [f"- {cell(line)}" for line in lines]
    text = "\n".join(summary) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    else:
        print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"server-count={len(servers)}\nskill-count={len(skills)}\nerror-count={len(errors)}\n")
    if output:
        with open(output, "w") as fh:
            json.dump({"servers": {label(k): v for k, v in servers.items()}, "skills": skills,
                       "findings": findings, "errors": lines}, fh, indent=1)
            fh.write("\n")


def main():
    if sys.version_info < (3, 11):
        print(f"::error title=mcp-scan::check.py needs Python 3.11 or later (found {sys.version.split()[0]}); use a runner image with it")
        return 1
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--precheck")
    ap.add_argument("--inspect", default="")
    ap.add_argument("--allowlist", required=True)
    ap.add_argument("--lock", default=".mcp-scan.lock")
    ap.add_argument("--write-lock", action="store_true")
    ap.add_argument("--skills", default=".claude/skills/*,.claude-plugin/plugin.json,.claude-plugin/marketplace.json")
    ap.add_argument("--scan", default="")
    ap.add_argument("--fail-on", default="high", choices=sorted(FAIL_ON))
    ap.add_argument("--output")
    args = ap.parse_args()

    errors = []
    allow_servers, allow_skills = load_allowlist(args.allowlist, errors)
    if args.precheck is not None:
        configs = [p.strip() for p in args.precheck.split(",") if p.strip()]
        count = precheck(configs, args.root, allow_servers, errors)
        for w, m in errors:
            print(f"::error title=mcp-scan::{esc(f'{w}: {m}')}")
        print(f"pre-check: {count} declared server(s) in {len(configs)} file(s), {len(errors)} error(s)")
        gh_out = os.environ.get("GITHUB_OUTPUT")
        if gh_out:
            with open(gh_out, "a") as fh:
                fh.write(f"server-count={count}\nerror-count={len(errors)}\n")
        return 1 if errors else 0

    lock_path = os.path.join(args.root, args.lock)
    lock = load_json(lock_path, {"version": 1, "servers": {}, "skills": {}})
    servers = collect_servers(load_json(args.inspect, {}), args.root, allow_servers, errors)
    skills = collect_skills(args.skills, args.root, allow_skills, errors)
    if args.write_lock:
        lock = write_lock(lock_path, lock, servers, skills)
    compare_with_lock(lock, args.lock, servers, skills, allow_servers, allow_skills, errors)
    findings = scan_findings(args.scan, FAIL_ON[args.fail_on], bool(servers or skills), errors) if args.scan else []
    report(servers, skills, findings, errors, args.output)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
