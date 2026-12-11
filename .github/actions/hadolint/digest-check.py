#!/usr/bin/env python3
"""Every FROM in the given Dockerfiles must reference an image by digest.

usage: digest-check.py DOCKERFILE...

A base image passes when it carries @sha256:<64 hex>. Stage aliases (FROM
build, matched case-insensitively as Docker does) and scratch are exempt.
Parsed as Docker reads a Dockerfile: the escape parser directive, full-line
comments only (a # inside an instruction is literal), line continuations,
heredoc bodies skipped (so `from x import y` in a RUN <<EOF is not a FROM),
keywords and AS in any case, flags such as --platform skipped. $VAR, ${VAR}
and ${VAR:-default} in FROM are filled from the ARG defaults declared before
the first FROM (the only ARGs a FROM can see); a FROM whose image still has
an unresolved variable passes only when the digest is written literally.

One ::error annotation per violation; unpinned-count goes to GITHUB_OUTPUT.
Exit 1 on any violation. Rationale: SecOps plan Step 24; hadolint DL3006 and
DL3007 accept a digest-less tag, so this check is separate.
"""
import os
import re
import sys
import tempfile

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}(?![0-9a-f])")
VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
HEREDOC = re.compile(r"<<(-?)([\"']?)([A-Za-z_][A-Za-z0-9_]*)\2")
DIRECTIVE = re.compile(r"^#\s*([a-zA-Z]+)\s*=\s*(\S+)\s*$")


def esc(text):
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def prop(text):
    return esc(text).replace(":", "%3A").replace(",", "%2C")


def instructions(lines):
    """Yield (line number, instruction text) with continuations joined and heredoc bodies dropped."""
    escape = "\\"
    i, n = 0, len(lines)
    # parser directives: leading `# key=value` lines only
    while i < n:
        m = DIRECTIVE.match(lines[i].strip())
        if not m:
            break
        if m.group(1).lower() == "escape" and m.group(2) in ("\\", "`"):
            escape = m.group(2)
        i += 1
    while i < n:
        raw = lines[i]
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        start, parts = i + 1, []
        while True:
            line = lines[i].rstrip("\r\n")
            body = line.rstrip()
            i += 1
            if body.endswith(escape):
                parts.append(body[: -len(escape)])
                # comment and blank lines inside a continuation are skipped, as Docker does
                while i < n and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
                    i += 1
                if i < n:
                    continue
            else:
                parts.append(line)
            break
        text = " ".join(p.strip() for p in parts)
        for m in HEREDOC.finditer(text):
            strip_tabs, word = m.group(1) == "-", m.group(3)
            while i < n:
                body = lines[i].rstrip("\r\n")
                i += 1
                if (body.lstrip("\t") if strip_tabs else body) == word:
                    break
        yield start, text


def arg_defaults(rest, into):
    for tok in rest.split():
        name, eq, val = tok.partition("=")
        if eq and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            into[name] = val.strip("\"'")


def expand(image, args):
    unresolved = []

    def sub(m):
        name, op, word = m.group(1) or m.group(4), m.group(2) or "", m.group(3) or ""
        val = args.get(name)
        is_set = val is not None and (val != "" or not op.startswith(":"))
        if op.endswith("+"):
            return word if is_set else ""
        if is_set:
            return val
        if op.endswith("-"):
            return word
        unresolved.append(name)
        return ""

    return VAR.sub(sub, image), unresolved


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def check(path):
    try:
        lines = open(_contained(path), encoding="utf-8", errors="replace").read().splitlines(True)
    except OSError as e:
        print(f"::error title=digest-pin::{esc(path)}: {esc(e.strerror or e)}")
        return 1
    args, stages, seen_from, bad = {}, set(), False, 0
    for lineno, text in instructions(lines):
        words = text.split()
        key = words[0].upper()
        if key == "ARG" and not seen_from:
            arg_defaults(text[len(words[0]):], args)
        if key != "FROM":
            continue
        seen_from = True
        rest = [w for w in words[1:] if not w.startswith("--")]
        if not rest:
            print(f"::error file={prop(path)},line={lineno},title=digest-pin::FROM with no image")
            bad += 1
            continue
        image = rest[0]
        alias = rest[2].lower() if len(rest) >= 3 and rest[1].upper() == "AS" else ""
        resolved, unresolved = expand(image, args)
        if resolved.lower() == "scratch" or resolved.lower() in stages:
            pass
        elif DIGEST.search(resolved):
            pass
        elif unresolved:
            print(f"::error file={prop(path)},line={lineno},title=digest-pin::FROM {esc(image)}: cannot verify a digest; "
                  f"{esc(', '.join(unresolved))} has no default before the first FROM")
            bad += 1
        else:
            print(f"::error file={prop(path)},line={lineno},title=digest-pin::FROM {esc(image)}: base image must be pinned by "
                  "digest (image:tag@sha256:...)")
            bad += 1
        if alias:
            stages.add(alias)
    return bad


def main(paths):
    total = sum(check(p) for p in paths)
    with open(os.environ.get("GITHUB_OUTPUT") or os.devnull, "a") as fh:
        fh.write(f"unpinned-count={total}\n")
    if total:
        print(f"digest-pin: {total} FROM line(s) without a digest")
        return 1
    print("digest-pin: all FROM lines pinned by digest")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
