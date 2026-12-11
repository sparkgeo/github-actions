# Model scan, ML-BOM and model signing

SecOps plan Step 26 (issue #104): a serialized model is a supply-chain artefact like any dependency. Pickle, PyTorch `.pt`/`.pth`, Keras `.h5`/`.keras` and TensorFlow SavedModel files execute code on load. `model-scan.yml` scans every model in the tree with [modelscan](https://github.com/protectai/modelscan), verifies [Sigstore model-signing](https://github.com/sigstore/model-transparency) signatures, enforces the hash pin for models the code loads at runtime, and writes a CycloneDX ML-BOM that also lists the MCP servers, skills and agents of the repository, so one document covers models, tools and servers (Step 26 Advanced).

## Policy

Applies to any project that ships or loads model weights (the plan's Appendix A question "Loads external AI model weights").

- **Scan before first load** (plan Step 26 Standard). In CI the scan runs before any step imports the model; in an image build, before the model is copied into the image. modelscan reads pickle, PyTorch, Keras, H5 and SavedModel files without loading them and exits non-zero on findings.
- **Prefer safetensors.** Pickle-format files (`.pkl .pickle .joblib .dill .dat .data .pt .pth .bin .ckpt`) run code on load; safetensors holds tensors only. Each pickle-format model gets a notice recommending a safetensors export when the source offers one. Not a gate: modelscan's findings are the gate.
- **Pull through the proxy** (not wired yet). The `registry-config` composite (#231) returns the proxy's Hugging Face endpoint as `hf-endpoint`; no workflow sets `HF_ENDPOINT` from it yet, so Hub downloads do not go through the proxy and the `models.json` pin is the record.
- A model loaded at runtime (pulled from a hub, an object store or an image layer) is **pinned by hash and listed in the ML-BOM**: an entry in `models.json` with `url`, `source`, `version` and `sha256`. An entry without `sha256` fails the PR. The loading code compares the downloaded file against that hash before use.
- A model committed to the tree is scanned on every PR; a `CRITICAL` or `HIGH` finding (code execution on load) fails it by default (`fail-on-severity`).
- Weights produced by a Sparkgeo workflow are signed with `model_signing` in that workflow (keyless, the workflow identity); consuming repositories verify with `verify-signature: sigstore` and the signing workflow's identity. While verify is on, a model listed in `models.json` with a `path` must carry its signature (deleting the `.sig` of a pinned model is an error, not a warning); other unsigned models are warnings until `require-signature: true`, which needs verify on (an unverified `.sig` file proves nothing).
- Agent code shipped from a repository (actions, workflows, skills) gets SLSA provenance through `build-provenance.yml` (#64); this gate does not repeat that.

## What runs

| Step | Tool | Notes |
|---|---|---|
| Install | modelscan 0.8.8 and model-signing 1.1.1 in a venv from the composite's hash-locked [`requirements.txt`](../.github/actions/modelscan/requirements.txt) (`--require-hashes --no-deps`); `tensorflow: true` uses `requirements-tensorflow.txt` instead (large) | the lock is built for Python 3.12 (ubuntu-24.04's `python3`); model-signing 1.1.1 imports `certifi` and `pyopenssl` without declaring them, so the lock lists both |
| Scan | `modelscan` over `paths` (default: the repository root), run from an empty directory with absolute paths | modelscan otherwise reads `./modelscan-settings.toml`, which the repository under test could use to switch its scanners off; the composite always scans with modelscan's defaults. Extensions modelscan scans: pickle (`.pkl .pickle .joblib .dill .dat .data`), PyTorch (`.bin .pt .pth .ckpt`), numpy `.npy`, Keras `.keras`, H5 `.h5`; SavedModel directories need `tensorflow: true`, otherwise they are a scan error |
| Report | [`report.py`](../.github/actions/modelscan/report.py) | lists every model file (`.pkl .pickle .joblib .dill .dat .data .pt .pth .bin .ckpt .npy .npz .h5 .hdf5 .keras .safetensors .onnx .gguf`, one table in `report.py` for discovery, coverage and the gate) and SavedModel directory with its SHA-256, applies the severity gate, the coverage check, the manifest pins and the signature checks, writes the ML-BOM. An issue modelscan finds inside an archive (`x.pt:archive/data.pkl`) or a SavedModel directory counts against that model |
| Coverage | `report.py` | a listed model modelscan did not scan is `not-scanned` in the summary and ML-BOM, never `clean`. For a format that can run code on load (pickle family, `.npy .npz`, `.h5 .hdf5 .keras`, SavedModel) that is an error: modelscan 0.8.8 skips `.hdf5`, for example, and a pickle it stops parsing part-way may already have run its payload. A manifest `path` outside `paths` is scanned too and held to the same check. A `.bin`, `.dat` or `.data` modelscan proves is not a pickle (rejected by magic number, or an unknown first opcode) is treated as data and dropped from the list; any other modelscan error on a code-capable file is an error, and on another file a warning |
| Verify | `model_signing verify sigstore` with `signature-identity`, or `key` with `public-key` (PEM text from a variable or secret; a key file inside the repository under test is refused, because the pull request could replace it) | per model with a sibling `<model>.sig`; a failed verification is an error; see Policy for unsigned models |
| Upload | `actions/upload-artifact` | `sbom/mlbom.cdx.json` as the `mlbom` artefact; same `sbom/` directory as the syft SBOM from `sbom-generate.yml` (#62), so a release step that uploads `sbom/*` ships both |

Severity bands come from modelscan: `CRITICAL` (operators that execute code: `exec`, `eval`, `os`, `subprocess`, `socket`, …), `HIGH` (operators that reach the network or filesystem without executing code), `MEDIUM` (unknown operators, Keras `Lambda` layers), `LOW` (none today).

## `models.json`

```json
{
  "models": [
    {
      "name": "classifier",
      "path": "models/classifier.pkl",
      "source": "https://github.com/sparkgeo/ml-training/releases/tag/v3.2.0",
      "version": "3.2.0",
      "sha256": "…",
      "license": "Apache-2.0",
      "datasets": [{"name": "training-2026-q3", "url": "s3://sparkgeo-ml/datasets/training-2026-q3/", "license": "proprietary"}]
    },
    {
      "name": "embedder",
      "url": "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/<commit>/model.safetensors",
      "source": "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2",
      "version": "<commit>",
      "sha256": "…",
      "license": "Apache-2.0",
      "datasets": [{"name": "s2orc", "url": "https://github.com/allenai/s2orc", "license": "ODC-By-1.0"}]
    }
  ]
}
```

A `path` entry describes a file in the tree: its `sha256` must equal the file's, and the entry's name, version, source and licence go into the ML-BOM component. A `url` entry describes a model fetched at runtime: it appears in the ML-BOM with `sparkgeo:loaded-at-runtime: true` and its hash. Models in the tree without an entry are still scanned and listed, with the hash as version and no source. `license` and `datasets` are optional; the plan's ML-BOM lists model, dataset, source and licence (Step 2 Advanced), so fill them where the source declares them.

## ML-BOM

`sbom/mlbom.cdx.json`, CycloneDX 1.6. Components:

| Component | `type` | From | Identity |
|---|---|---|---|
| model in the tree | `machine-learning-model` | discovery plus `models.json` | SHA-256 of the file (a SavedModel directory: SHA-256 over its sorted relative paths and file hashes); properties `sparkgeo:path`, `sparkgeo:format`, `sparkgeo:signed`, `sparkgeo:modelscan`, `sparkgeo:signature-verified` |
| model loaded at runtime | `machine-learning-model` | `models.json` `url` entries | the pinned SHA-256; `externalReferences` distribution URL; licence when declared |
| dataset | `data` | `datasets` of a `models.json` entry | name; distribution URL and licence when declared; referenced from the model's `modelCard.modelParameters.datasets` |
| MCP server | `application` | `.mcp-scan.lock` (#103) | the tool-description hash; property `sparkgeo:mcp-config` |
| skill or plugin manifest | `file` | `.mcp-scan.lock` | file hash |
| agent | `application` | active rows of `docs/ai-agents.md` (#102) | config path, class, risk tier, owner and kill switch as properties |

## Signing

In the workflow that produces the weights (`permissions: id-token: write`; install model-signing from the composite's `requirements.txt`):

```bash
model_signing sign sigstore models/classifier.pkl --signature models/classifier.pkl.sig --use_ambient_credentials
```

The signature is a Sigstore bundle whose certificate names the workflow: identity `https://github.com/<org>/<repo>/.github/workflows/<file>.yml@refs/heads/main`, issuer `https://token.actions.githubusercontent.com`. Commit or publish `.sig` next to the model. Consumers verify:

```yaml
jobs:
  model-scan:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/model-scan.yml@<SHA>
    with:
      actions-ref: <SHA>   # same SHA as above
      verify-signature: sigstore
      signature-identity: https://github.com/sparkgeo/ml-training/.github/workflows/train.yml@refs/heads/main
      # require-signature: true   # once every model is signed
      # tensorflow: true          # SavedModel directories
      # artifact-name: mlbom-x    # a distinct name per call when called twice in one run
```

A directory model (SavedModel) is signed and verified as a directory: `model_signing sign sigstore tf/savedmodel --signature tf/savedmodel.sig --use_ambient_credentials`.

Key mode (`verify-signature: key`) is for self-hosted signing: pass the PEM public key as text, for example `public-key: ${{ vars.MODEL_SIGNING_PUB }}`.

## Tested

[`tests/modelscan/run.sh`](../tests/modelscan/run.sh) runs modelscan over a fixture repository with a malicious pickle (`os.system` on load), a safe pickle, a safetensors file, a SavedModel directory and a key-signed pickle, then checks the severity gate at each threshold, key verification of the signed model, a tampered copy, `require-signature`, the manifest pins, and the ML-BOM contents down to the MCP server, skill and agent components. It also checks the fail-closed paths: a missing or silent verifier, an unknown severity, `require-signature` without verify, a key inside the repository, a deleted `.sig` of a pinned model, an unscanned `.hdf5`, archive-member issues, paths outside the repository, newline-bearing file names, and `report.py` run from the reusable workflow's sparse checkout. Keyless sigstore verification is tested with a stub `model_signing` that checks the arguments, not against the public Sigstore instance (that needs an OIDC token). The CI job runs it, then the composite on this repository (no models) and asserts an empty ML-BOM, then the composite on the malicious pickle next to a repository `modelscan-settings.toml` that disables every scanner, and asserts the CRITICAL finding still fails it. `model-scan-workflow` runs the reusable workflow at the PR head.
