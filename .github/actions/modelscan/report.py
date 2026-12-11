#!/usr/bin/env python3
"""Model scan gate and CycloneDX ML-BOM (issue #104).

Usage: report.py --root DIR --scan modelscan.json[,more.json] [--paths DIR,FILE] [--manifest models.json]
                 [--fail-on-severity critical|high|medium|low]
                 [--verify none|sigstore|key --identity I --identity-provider P --public-key K
                  --signature-suffix .sig --model-signing-cmd CMD] [--require-signature]
                 [--inventory docs/ai-agents.md] [--lock .mcp-scan.lock]
                 [--mlbom sbom/mlbom.cdx.json] [--output report.json]

1. Model files under --paths (default: all of --root; extensions in EXTENSIONS, plus every directory
   holding saved_model.pb) are listed with their sha256. A directory model
   is hashed over its sorted relative paths and file hashes.
2. modelscan issues at or above --fail-on-severity are errors; a modelscan
   error (unreadable file, missing extra such as tensorflow) is an error.
3. --manifest lists models the code loads at runtime or expects in the tree:
   {"models": [{"name", "path" | "url", "source", "version", "sha256",
   "license", "datasets": [{"name", "url", "license"}]}]}. Every entry needs a sha256 (the pin); a "path" entry's
   sha256 must equal the file's. That is the policy: a model loaded at
   runtime is pinned by hash and listed in the ML-BOM.
4. With --verify, a model with a sibling <path><suffix> signature is
   verified through `model_signing verify sigstore|key`; a failed
   verification is an error, an unsigned model is reported and is an error
   with --require-signature.
5. The ML-BOM (CycloneDX 1.6) lists every model (type machine-learning-model),
   plus the MCP servers and skills from --lock and the agent rows from the
   --inventory table (issue #102), so one document covers models, tools and
   servers. A model's declared datasets become CycloneDX "data" components
   referenced from its modelCard (plan Step 2 Advanced: model, dataset,
   source, licence).
6. Pickle-format files (PICKLE) get a notice recommending safetensors (plan
   Step 26: "safetensors preferred over pickle formats"); no gate.
Standard library only; run with python3 -I.
"""

import argparse
import glob
import hashlib
import json
import os
import pickletools
import posixpath
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ai-inventory"))
from check import parse_inventory  # noqa: E402  (issue #102 inventory table parser)

# One table for discovery, modelscan coverage and the gate: extension -> (format, can run code on load).
# The pickle-capable rows are every extension modelscan 0.8.8 opens as pickle,
# PyTorch or numpy (modelscan/settings.py); one it did not scan is an error.
FORMATS = {
    ".pkl": ("pickle", True), ".pickle": ("pickle", True), ".joblib": ("pickle", True), ".dill": ("pickle", True),
    ".dat": ("pickle", True), ".data": ("pickle", True),
    ".pt": ("pickle", True), ".pth": ("pickle", True), ".bin": ("pickle", True), ".ckpt": ("pickle", True),
    ".npy": ("numpy", True), ".npz": ("numpy", True),  # object arrays load through pickle with allow_pickle
    ".h5": ("hdf5", True), ".hdf5": ("hdf5", True), ".keras": ("keras", True),
    ".safetensors": ("safetensors", False), ".onnx": ("onnx", False), ".gguf": ("gguf", False),
}
EXTENSIONS = tuple(FORMATS)
SEVERITIES = ["low", "medium", "high", "critical"]
# formats that run code on load through pickle; safetensors holds tensors only
PICKLE = tuple(ext for ext, (fmt, _) in FORMATS.items() if fmt == "pickle")
# formats that can run code on load; one modelscan did not scan is an error
RUNS_CODE = tuple(ext for ext, (_, runs) in FORMATS.items() if runs)
# extensions data files share with pickles: modelscan proving one is not a pickle drops it from the models
GENERIC = (".bin", ".dat", ".data")
# joblib's compressor and legacy prefixes (zlib, gzip, bz2, xz, lzma, lz4, "ZF"), zstd, zip, and a
# pickle PROTO byte: a loader may unpack or read these as a pickle, so they never count as data
PICKLE_OPCODES = {op.code.encode("latin-1") for op in pickletools.opcodes}
PACKED = (b"\x78", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x5d\x00", b"\x04\x22\x4d\x18", b"ZF", b"\x28\xb5\x2f\xfd", b"PK\x03\x04", b"\x80")


def data_only(root, rel):
    """A generic-extension file that is not packed: modelscan's not-a-pickle verdict can stand."""
    if not rel.lower().endswith(GENERIC):
        return False
    try:
        with open(_contained(os.path.join(root, rel)), "rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    # positive proof: the unpickler rejects the first byte, so nothing in the file can run
    return not head or (head[:1] not in PICKLE_OPCODES and not head.startswith(PACKED))
EXCLUDE = (".git", "node_modules", ".sparkgeo-github-actions", ".sparkgeo-policies")


def model_key(rel, models):
    """The discovered model a modelscan source belongs to: an archive member
    (x.pt:archive/data.pkl) maps to the archive, a file inside a SavedModel
    directory to the directory; None when no discovered model holds it."""
    if rel in models:
        return rel
    head = rel.split(":", 1)[0]
    if head in models:
        return head
    for key in models:
        if head.startswith(key + "/"):
            return key
    return None


def repo_rel(path):
    """Repository-relative POSIX path, or None when it is absolute or leaves the root."""
    rel = posixpath.normpath(path.replace(os.sep, "/"))
    if rel.startswith("/") or rel == ".." or rel.startswith("../"):
        return None
    return rel


def model_format(rel):
    low = rel.lower()
    for ext, (name, _) in FORMATS.items():
        if low.endswith(ext):
            return name
    return "savedmodel" if "." not in os.path.basename(rel) else "other"


def dataset_components(m, owner_ref):
    """CycloneDX data components for a manifest entry's datasets, and the modelCard refs to them."""
    comps, refs = [], []
    for d in m.get("datasets") or []:
        name = d.get("name") or d.get("url")
        if not name:
            continue
        ref = f"data:{name}"
        c = {"type": "data", "bom-ref": ref, "name": name,
             "properties": [{"name": "sparkgeo:used-by", "value": owner_ref}]}
        if d.get("url"):
            c["externalReferences"] = [{"type": "distribution", "url": d["url"]}]
        if d.get("license"):
            c["licenses"] = [{"license": {"id": d["license"]}}]
        comps.append(c)
        refs.append({"ref": ref})
    return comps, refs


def esc(text):
    """Workflow-command encoding: file names and pickle strings must not start a new command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def sha256_file(path):
    h = hashlib.sha256()
    with open(_contained(path), "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_dir(path):
    h = hashlib.sha256()
    for dirpath, _, files in sorted(os.walk(path)):
        for f in sorted(files):
            full = os.path.join(dirpath, f)
            h.update(os.path.relpath(full, path).encode() + b"\0" + sha256_file(full).encode() + b"\n")
    return h.hexdigest()


def discover(root, paths):
    """{relative path: sha256} for model files and SavedModel directories under paths."""
    found = {}
    for start in paths or ["."]:
        start_abs = os.path.join(root, start)
        if os.path.isfile(start_abs):
            rel = os.path.relpath(start_abs, root).replace(os.sep, "/")
            if rel.lower().endswith(EXTENSIONS):
                found[rel] = sha256_file(start_abs)
            continue
        for dirpath, dirs, files in os.walk(start_abs):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDE)
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            if "saved_model.pb" in files:
                found[rel_dir] = sha256_dir(dirpath)
                dirs[:] = []
                continue
            for f in sorted(files):
                if f.lower().endswith(EXTENSIONS):
                    rel = f if rel_dir == "." else f"{rel_dir}/{f}"
                    found[rel] = sha256_file(os.path.join(dirpath, f))
    return found


def verify(cmd, mode, root, rel, sig, args):
    argv = cmd.split() + ["verify", mode, rel, "--signature", sig]
    if mode == "sigstore":
        argv += ["--identity", args.identity, "--identity_provider", args.identity_provider]
    else:
        argv += ["--public_key", args.public_key]
    try:
        p = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    out = (p.stdout + p.stderr).strip()
    return p.returncode == 0 and "Verification succeeded" in out, out.splitlines()[-1] if out else f"exit {p.returncode}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--scan", default="")
    ap.add_argument("--paths", default="", help="comma-separated scan roots; discovery is limited to them")
    ap.add_argument("--manifest", default="models.json")
    ap.add_argument("--fail-on-severity", default="high", choices=SEVERITIES)
    ap.add_argument("--verify", default="none", choices=["none", "sigstore", "key"])
    ap.add_argument("--identity", default="")
    ap.add_argument("--identity-provider", default="")
    ap.add_argument("--public-key", default="")
    ap.add_argument("--signature-suffix", default=".sig")
    ap.add_argument("--model-signing-cmd", default="model_signing")
    ap.add_argument("--require-signature", action="store_true")
    ap.add_argument("--inventory", default="docs/ai-agents.md")
    ap.add_argument("--lock", default=".mcp-scan.lock")
    ap.add_argument("--mlbom", default="")
    ap.add_argument("--output")
    args = ap.parse_args()

    errors, warnings, notices = [], [], []
    paths = []
    for p in (p.strip() for p in args.paths.split(",")):
        if not p:
            continue
        if repo_rel(p) is None:
            errors.append(f"paths: {p} is outside the repository")
        else:
            paths.append(repo_rel(p))
    if args.verify == "sigstore" and not (args.identity and args.identity_provider):
        errors.append("verify-signature sigstore needs signature-identity and signature-identity-provider")
    if args.verify == "key" and not args.public_key:
        errors.append("verify-signature key needs public-key")
    if args.verify == "key" and args.public_key:
        key_abs = os.path.realpath(os.path.join(args.root, args.public_key))
        if key_abs == os.path.realpath(args.root) or key_abs.startswith(os.path.realpath(args.root) + os.sep):
            errors.append("public-key is inside the repository under test, so a pull request could replace it; pass the PEM key from a variable or secret")
    if args.require_signature and args.verify == "none":
        errors.append("require-signature needs verify-signature sigstore or key: an unverified .sig file proves nothing")
    if errors:  # a bad input is not a scan result: stop before reporting a partial gate
        for e in errors:
            print(f"::error title=model-scan::{e}")
        return 2
    models = {rel: {"sha256": h, "severity": None, "issues": [], "signed": False, "verified": None} for rel, h in discover(args.root, paths).items()}

    # modelscan reports
    threshold = SEVERITIES.index(args.fail_on_severity)
    for path in [p for p in args.scan.split(",") if p.strip()]:
        with open(path) as fh:
            rep = json.load(fh)
        base = os.path.relpath(rep["summary"]["absolute_path"], os.path.abspath(args.root)).replace(os.sep, "/")
        base = "" if base == "." else base + "/"
        summary_ = rep.get("summary", {})
        for src in summary_.get("scanned", {}).get("scanned_files", []):
            key = model_key(src if src.startswith(base) and base else f"{base}{src}", models)
            if key:
                models[key]["scanned"] = True
        for sk in summary_.get("skipped", {}).get("skipped_files", []):
            src = sk.get("source") or ""
            key = model_key(src if src.startswith(base) and base else f"{base}{src}", models)
            if key:
                models[key].setdefault("skipped", sk.get("category") or "skipped")
        for issue in rep.get("issues", []):
            src = issue.get("source") or ""
            rel = src if src.startswith(base) and base else f"{base}{src}"
            if os.path.isfile(os.path.join(args.root, rel)) or rel in models:
                pass
            elif base and os.path.isfile(os.path.join(args.root, base.rstrip("/"))):
                rel = base.rstrip("/")  # -p pointed at a single file
            sev = (issue.get("severity") or "").lower()
            scanner = (issue.get("scanner") or "").rsplit(".", 1)[-1]
            if sev not in SEVERITIES:  # fail closed on a severity this gate cannot rank
                errors.append(f"{rel}: modelscan severity {sev.upper() or '(none)'} is not one of {', '.join(SEVERITIES)}: {issue.get('description')} ({scanner})")
                continue
            key = model_key(rel, models)
            if key is None and os.path.isfile(os.path.join(args.root, rel)):
                key = rel
                models[rel] = {"sha256": sha256_file(os.path.join(args.root, rel)), "severity": None, "issues": [], "signed": False, "verified": None}
            entry = models.get(key) if key else None
            if entry is not None:
                entry["scanned"] = True  # an issue in a file the walk did not list is still gated, not added as a model
                entry["issues"].append(f"{sev.upper()}: {issue.get('description')}")
                if entry["severity"] is None or SEVERITIES.index(sev) > SEVERITIES.index(entry["severity"]):
                    entry["severity"] = sev
            if SEVERITIES.index(sev) >= threshold:
                errors.append(f"{rel}: {sev.upper()}: {issue.get('description')} ({scanner})")
        for err in rep.get("errors", []):
            src = err.get("source") or ""
            msg = f"{base}{src}: modelscan {(err.get('category') or 'ERROR').lower()}: {err.get('description')}"
            key = model_key(f"{base}{src}", models)
            # an unknown first opcode: the unpickler stops before running anything, so it is not a pickle
            # only for .bin/.dat/.data that are not compressed; a .pkl or .joblib modelscan cannot read stays an error
            if err.get("category") == "PICKLE_GENOPS" and "at position 0," in (err.get("description") or "") and key and data_only(args.root, key):
                if key:
                    models[key].setdefault("skipped", "NOT_PICKLE")
                warnings.append(msg)
                continue
            # an unreadable file in a format that can run code is never passed; another
            # unreadable file (vendored node_modules, a data format) is reported, not gated
            (errors if key or src.split(":", 1)[0].lower().endswith(RUNS_CODE) else warnings).append(msg)

    # a .bin, .dat or .data modelscan proved is not a pickle or zip is a data file, not a model
    for rel in [r for r, e in models.items() if data_only(args.root, r) and not e.get("scanned") and e.get("skipped") in ("MAGIC_NUMBER", "NOT_PICKLE")]:
        del models[rel]

    # manifest: runtime models pinned by hash, listed before the coverage check so they are held to it
    manifest_path = os.path.join(args.root, args.manifest)
    manifest = []
    if os.path.exists(manifest_path):
        with open(manifest_path) as fh:
            manifest = json.load(fh).get("models", [])
    for i, m in enumerate(manifest):
        label = f"{args.manifest}: {m.get('name') or m.get('path') or m.get('url') or f'entry {i + 1}'}"
        if not m.get("sha256"):
            errors.append(f"{label}: no sha256; a model loaded at runtime is pinned by hash")
        if not m.get("source"):
            errors.append(f"{label}: no source")
        if m.get("path"):
            rel = repo_rel(m["path"])
            if rel is None:
                errors.append(f"{label}: path {m['path']} is outside the repository")
            elif rel not in models and not os.path.exists(os.path.join(args.root, rel)):
                errors.append(f"{label}: path {rel} is not in the repository")
            else:
                if rel not in models:  # pinned outside the scanned paths: hash it, it is not scanned
                    full = os.path.join(args.root, rel)
                    models[rel] = {"sha256": sha256_dir(full) if os.path.isdir(full) else sha256_file(full),
                                   "severity": None, "issues": [], "signed": False, "verified": None}
                models[rel]["manifest"] = m
                if m.get("sha256") and m["sha256"].removeprefix("sha256:").lower() != models[rel]["sha256"]:
                    errors.append(f"{label}: sha256 {m['sha256']} does not match the file ({models[rel]['sha256']})")

    # discovered and manifest models modelscan did not open are not clean
    scanning = bool([p for p in args.scan.split(",") if p.strip()])
    for rel, entry in sorted(models.items()):
        if entry.get("scanned") or not (scanning or entry.get("manifest")):
            continue
        why = entry.get("skipped", "not in any modelscan report")
        if not (rel.lower().endswith(RUNS_CODE) or model_format(rel) == "savedmodel"):
            continue  # data-only format (safetensors, onnx, gguf): labelled not-scanned below
        if why in ("MAGIC_NUMBER", "NOT_PICKLE") and data_only(args.root, rel):  # not a pickle or zip, so no loader runs it as one
            warnings.append(f"{rel}: modelscan did not scan it ({why})")
        else:
            errors.append(f"{rel}: modelscan did not scan it ({why}) and the format can run code on load")

    # signatures
    for rel, entry in models.items():
        sig = rel + args.signature_suffix
        if os.path.exists(os.path.join(args.root, sig)):
            entry["signed"] = True
            if args.verify != "none":
                ok, msg = verify(args.model_signing_cmd, args.verify, args.root, rel, sig, args)
                entry["verified"] = ok
                if not ok:
                    errors.append(f"{rel}: signature {sig} did not verify: {msg}")
        elif args.require_signature:
            errors.append(f"{rel}: unsigned (no {sig}); require-signature is on")
        elif args.verify != "none" and entry.get("manifest"):  # deleting a pinned model's .sig must not downgrade to a warning
            errors.append(f"{rel}: unsigned (no {sig}); it is in {args.manifest} and verify-signature is on")
        else:
            warnings.append(f"{rel}: unsigned (no {sig})")

    for rel in sorted(models):
        models[rel]["format"] = model_format(rel)
        if models[rel]["format"] == "pickle" and models[rel]["sha256"]:
            notices.append(f"{rel}: pickle format runs code on load; prefer a safetensors export when the source offers one (plan Step 26)")

    # ML-BOM
    components, data_components = [], {}
    for rel, entry in sorted(models.items()):
        m = entry.get("manifest") or {}
        c = {"type": "machine-learning-model", "bom-ref": f"model:{rel}", "name": m.get("name") or os.path.basename(rel),
             "version": str(m.get("version") or entry["sha256"] or "unknown")[:64],
             "properties": [{"name": "sparkgeo:path", "value": rel},
                            {"name": "sparkgeo:signed", "value": str(entry["signed"]).lower()},
                            {"name": "sparkgeo:modelscan", "value": entry["severity"] or ("clean" if entry.get("scanned") else "not-scanned")}]}
        if entry["sha256"]:
            c["hashes"] = [{"alg": "SHA-256", "content": entry["sha256"]}]
        if m.get("source"):
            c["externalReferences"] = [{"type": "distribution", "url": m["source"]}]
        c["properties"].append({"name": "sparkgeo:format", "value": entry["format"]})
        if m.get("license"):
            c["licenses"] = [{"license": {"id": m["license"]}}]
        comps, refs = dataset_components(m, c["bom-ref"])
        if refs:
            c["modelCard"] = {"modelParameters": {"datasets": refs}}
            data_components.update({d["bom-ref"]: d for d in comps})
        if entry["verified"] is not None:
            c["properties"].append({"name": "sparkgeo:signature-verified", "value": str(entry["verified"]).lower()})
        components.append(c)
    for m in manifest:
        if m.get("url"):
            c = {"type": "machine-learning-model", "bom-ref": f"model:{m['url']}", "name": m.get("name") or m["url"],
                 "version": str(m.get("version") or "unknown"), "externalReferences": [{"type": "distribution", "url": m["url"]}],
                 "properties": [{"name": "sparkgeo:loaded-at-runtime", "value": "true"}]}
            if m.get("sha256"):
                c["hashes"] = [{"alg": "SHA-256", "content": m["sha256"].removeprefix("sha256:")}]
            if m.get("source"):
                c["externalReferences"].append({"type": "website", "url": m["source"]})
            if m.get("license"):
                c["licenses"] = [{"license": {"id": m["license"]}}]
            comps, refs = dataset_components(m, c["bom-ref"])
            if refs:
                c["modelCard"] = {"modelParameters": {"datasets": refs}}
                data_components.update({d["bom-ref"]: d for d in comps})
            components.append(c)
    components += list(data_components.values())
    lock_path = os.path.join(args.root, args.lock)
    lock = {}
    if os.path.exists(lock_path):
        with open(lock_path) as fh:
            lock = json.load(fh)
    for key, h in sorted(lock.get("servers", {}).items()):
        cfg, sep, name = key.partition("::")  # lock keys are <config path>::<server name>
        if not sep:
            cfg, name = "", key
        components.append({"type": "application", "bom-ref": f"mcp:{key}", "name": name, "version": h.removeprefix("sha256:")[:12],
                           "hashes": [{"alg": "SHA-256", "content": h.removeprefix("sha256:")}],
                           "properties": [{"name": "sparkgeo:mcp-config", "value": cfg}, {"name": "sparkgeo:kind", "value": "mcp-server"}]})
    for path, h in sorted(lock.get("skills", {}).items()):
        components.append({"type": "file", "bom-ref": f"skill:{path}", "name": path, "version": h.removeprefix("sha256:")[:12],
                           "hashes": [{"alg": "SHA-256", "content": h.removeprefix("sha256:")}],
                           "properties": [{"name": "sparkgeo:kind", "value": "skill"}]})
    rows, inv_errors = parse_inventory(os.path.join(args.root, args.inventory)) if os.path.exists(os.path.join(args.root, args.inventory)) else ([], [])
    warnings += [f"{args.inventory}: {e}" for e in inv_errors]
    for r in rows:
        if (r.get("lifecycle state") or "").lower() == "retired":
            continue
        components.append({"type": "application", "bom-ref": f"agent:{r.get('name')}", "name": r.get("name", ""),
                           "version": r.get("lifecycle state", ""), "supplier": {"name": r.get("provider", "")},
                           "properties": [{"name": f"sparkgeo:{k.replace(' ', '-')}", "value": r.get(k, "")}
                                          for k in ("config path", "class", "risk tier", "owner", "kill switch")]})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "tools": {"components": [{"type": "application", "name": "sparkgeo/github-actions modelscan", "version": "1"}]},
                        "component": {"type": "application", "name": os.environ.get("GITHUB_REPOSITORY", os.path.basename(os.path.abspath(args.root))),
                                      "version": os.environ.get("GITHUB_SHA", "local")}},
           "components": components}
    if args.mlbom:
        os.makedirs(os.path.dirname(os.path.join(args.root, args.mlbom)) or ".", exist_ok=True)
        with open(os.path.join(args.root, args.mlbom), "w") as fh:
            json.dump(bom, fh, indent=1)
            fh.write("\n")

    for e in errors:
        print(f"::error title=model-scan::{esc(e)}")
    for w in warnings:
        print(f"::warning title=model-scan::{esc(w)}")
    for n in notices:
        print(f"::notice title=model-scan::{esc(n)}")
    n_models = sum(1 for e in models.values() if e["sha256"])
    summary = [f"## Model scan: {n_models} model(s), {len(manifest)} manifest entr{'y' if len(manifest) == 1 else 'ies'}, {len(components)} ML-BOM component(s), {len(errors)} error(s), {len(warnings)} warning(s)", ""]
    if models:
        summary += ["| Model | SHA-256 | modelscan | Signature |", "|---|---|---|---|"]
        for rel, e in sorted(models.items()):
            sig = "verified" if e["verified"] else "failed" if e["verified"] is False else "signed" if e["signed"] else "unsigned"
            summary.append(f"| `{rel}` | `{(e['sha256'] or '')[:12]}` | {(e['severity'] or ('clean' if e.get('scanned') else 'not-scanned')).upper()} | {sig} |")
    if errors:
        summary += ["", "### Errors", ""] + [f"- {e}" for e in errors]
    if warnings:
        summary += ["", "### Warnings", ""] + [f"- {w}" for w in warnings]
    # one line per entry: a newline in a file name must not split a row or, on stdout, start a command
    text = "\n".join(line.replace("\r", "\\r").replace("\n", "\\n") for line in summary) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as fh:
            fh.write(text)
    else:
        print(text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"model-count={n_models}\nerror-count={len(errors)}\ncomponent-count={len(components)}\n")
    if args.output:
        with open(args.output, "w") as fh:
            json.dump({"models": models, "errors": errors, "warnings": warnings, "notices": notices, "components": len(components)}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
