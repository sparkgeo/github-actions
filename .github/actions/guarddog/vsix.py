"""Scan local .vsix files with GuardDog's full analyzer (issue #229).

`guarddog extension scan <file>.vsix` runs only the source-code rules on a
local file and returns no risk score, so the gate would have no label to
compare with fail-on-severity. This unpacks each file and runs the same analyzer the
marketplace path uses, then writes the verify-shaped list gate.py reads,
keyed publisher.name@version from extension/package.json.

Usage: vsix.py OUT.json FILE.vsix [FILE.vsix ...]
"""

import hashlib
import json
import sys
import tempfile
import zipfile
from pathlib import Path

from guarddog.scanners.extension_scanner import ExtensionScanner

MAX_BYTES, MAX_FILES = 500 * 1024 * 1024, 50_000  # a real extension is far smaller


def identity(root, path):
    """publisher.name and version from the extension manifest, so an allowlist
    entry covers one build and not whatever later sits at the same path."""
    try:
        manifest = json.loads((Path(root) / "extension" / "package.json").read_text())
        if manifest.get("publisher") and manifest.get("name") and manifest.get("version"):
            return f"{manifest['publisher']}.{manifest['name']}", str(manifest["version"])
    except (OSError, ValueError):
        pass
    return path, ""  # no manifest: keyed by path, as GuardDog has no other identity for it


def main():
    scanner = ExtensionScanner()
    out = []
    for path in sys.argv[2:]:
        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            size = sum(i.file_size for i in infos)
            if len(infos) > MAX_FILES or size > MAX_BYTES:
                sys.exit(f"::error file={path},title=malicious-package-check::{path} unpacks to {len(infos)} files, "
                         f"{size // (1024 * 1024)} MiB (limits {MAX_FILES} files, {MAX_BYTES // (1024 * 1024)} MiB); not scanned")
            # extractall drops absolute paths and ".." components.
            archive.extractall(tmp)
            name, version = identity(tmp, path)
            # The build's hash in the version: a reviewed exception never covers a different file.
            version = f"{version}+sha256.{hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]}".lstrip("+")
            out.append({"dependency": name, "version": version, "path": path, "result": scanner.analyzer.analyze(tmp)})
    with open(sys.argv[1], "w") as handle:
        json.dump(out, handle)


if __name__ == "__main__":
    main()
