# Supplier SBOM intake

Our own SBOMs cover code we build. Software we install or ship from vendors (an on-premises appliance, a desktop SDK, a commercial plug-in) is a larger supply-chain risk and usually less visible. The Step 30 contract clause makes vendors deliver an SBOM, and VEX where they have it. The reusable workflow [`supplier-sbom.yml`](../.github/workflows/supplier-sbom.yml) is where the delivery lands (SecOps plan Step 2 Standard, issue #233). The usage example is in the [README](../README.md#supplier-sbom-intake-cve-bin-tool-dependency-track).

## What the intake does

- **SBOM delivered.** CycloneDX JSON (1.2 or later) is used as delivered. SPDX JSON is converted with syft, because Dependency-Track ingests CycloneDX. Other formats (SPDX tag-value, CycloneDX XML) are rejected with an error; convert them first.
- **No SBOM delivered.** [cve-bin-tool](https://github.com/intel/cve-bin-tool) builds one from the binary, archive or installer. The SBOM names the supplier and version as its component, and its metadata says we generated it from the binary (`sparkgeo:sbom-origin: generated-from-binary`), so nobody mistakes it for the vendor's. A delivered SBOM is marked `supplier-delivered`; a vendor-set origin property is replaced. cve-bin-tool runs as a detector only, offline, against an empty database in a fresh `HOME` (`seed_db.py`): Dependency-Track does the CVE matching, so the NVD is never downloaded.
- **Validation.** Every SBOM is checked against the CycloneDX schema for its `specVersion`, and checked again after the origin marking. CycloneDX 1.2 has no metadata properties, so a 1.2 SBOM gets no origin property and a warning says so. Components with no version or no purl/CPE are listed as warnings, because they match no advisory.
- **Artefact.** The SBOM, and the vendor's VEX when one is given, are kept as the workflow artefact `supplier-sbom-<supplier>-<version>`. The artefact is uploaded even when a later step fails, so a rejected delivery can be looked at.
- **Inputs.** `supplier` and `version` may hold letters, digits, space and `. _ + -` only, because they name the Dependency-Track project and the artefact.

## Dependency-Track upload

The upload runs in its own job, which downloads the artefact and runs `upload.sh` (curl and jq only). The intake job, which installs Python packages and unpacks the vendor's delivery, never receives the API key.

Set up once:

1. Create a parent project named `Suppliers` (or the `dtrack-parent` input) **with no version**. Uploads do not create it; without it Dependency-Track answers 404, and the job says to create it.
2. Create a team API key with `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` and, for VEX, `VULNERABILITY_ANALYSIS`. Store it as the secret `DTRACK_API_KEY` and pass it in the caller's `secrets:` block.
3. Set the repository or org variable `DTRACK_URL` to the `https://` address. Plain http is refused, so the key never crosses the network in clear text.

When only one of `DTRACK_URL` and `DTRACK_API_KEY` is set, nothing is uploaded and a warning says why. The `uploaded` output is `true` once Dependency-Track accepts the SBOM.

The SBOM goes to `PUT /api/v1/bom` as project `<supplier>` `<version>` under the parent. Dependency-Track applies the parent only when it creates the project: if a project with that name and version already exists anywhere, the BOM replaces its components and the VEX applies to it. Use supplier names that cannot clash with our own project names (the vendor's legal or product name, not ours). The key has no portfolio read access, so the intake cannot check this for you. A vendor's CycloneDX VEX goes to `PUT /api/v1/vex`, after `GET /api/v1/event/token/<token>` reports that the BOM is processed: Dependency-Track applies a VEX only to findings that already exist. The wait is up to 10 minutes; past that the job fails and says to re-run. An OpenVEX file is kept in the artefact but not uploaded.

## Vendor VEX is a claim, not a decision

A `not_affected`, `false_positive` or `resolved` state in the vendor's VEX would close the finding in Dependency-Track on import. Our own VEX statements need security-team review before they can hide a CVE, and a vendor's claims get the same treatment: with `vex-trust: review` (the default) they are uploaded as `in_triage`, with the vendor's state and justification kept in the analysis detail, so a person accepts or rejects each one in Dependency-Track. `vex-trust: accept` uploads the vendor's states as they are; use it only for a vendor whose VEX you have agreed to trust.

## Versions and licence

**Dependency-Track version.** v4 reached end of life on 9 December 2026 ([endoflife.date](https://endoflife.date/dependency-track)): no more v4 patches, and the `:latest` image tag moves to v5. New installations start on v5, and existing v4 ones should migrate. The upload uses only endpoints both versions serve. Running Dependency-Track itself is a platform concern (#56).

**Pinned tools.** Python packages come from hash-locked files next to the composite: `requirements.txt` (cyclonedx-python-lib) and `requirements-generate.txt` (adds cve-bin-tool 3.4, used only in generate mode), wheels only. gsutil is left out: cve-bin-tool runs it only to download OSV data, which `--offline` never does. Dependabot does not update these files, or the `syft-version` default; bump them by hand (regenerate the locks with the command in their header). cve-bin-tool 3.4 is the latest release; `seed_db.py` uses its internals, and the CI zlib run catches a break on a bump. syft is downloaded at a pinned version and checked against a SHA-256 recorded in the composite; a different `syft-version` needs `syft-sha256`.

**Licence.** cve-bin-tool is GPL-3.0. It runs in CI on our side and is never redistributed, which the licence policy (#69) treats as outside the copyleft concern.

## Tests

`tests/supplier-sbom/run.sh` checks `sbom.py` (schema validation and revalidation, origin marking for both origins, CycloneDX 1.2, nested components, escaping of vendor text in workflow commands, rejected formats) and `upload.sh` against a stub Dependency-Track (`tests/supplier-sbom/stub_dtrack.py`): the requests, waiting for BOM processing, the VEX review rewrite, a rejected key, a missing parent and a plain-http URL. The `supplier-sbom` CI job runs the composite on an SPDX fixture, on an archive carrying zlib 1.2.11's version strings (cve-bin-tool must list zlib), and with an upload to the stub. A real Dependency-Track container is not started in CI: it needs minutes to start and an API key created through its admin API.
