#!/usr/bin/env bash
# Checks the modelscan composite's report.py against the fixture repository:
# a live modelscan of a malicious and a safe pickle, the fail-on-severity
# gate, a SavedModel directory without the tensorflow extra, key-mode
# signature verification (a signed model, a tampered copy, require-signature),
# the runtime-model manifest pin, and the ML-BOM contents (models, MCP
# server, skill, agent row), and the fail-closed paths (broken verifier,
# unknown severity, inputs outside the repository, a report.py copied
# without the rest of the tree). Needs python3 3.12, jq and the scanners
# (MODELSCAN, MODEL_SIGNING; default: a venv from the composite's
# hash-locked requirements.txt).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
REPORT="${ROOT}/.github/actions/modelscan/report.py"
FIX="${HERE}/fixtures/repo"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
if [ -z "${MODELSCAN:-}" ] || [ -z "${MODEL_SIGNING:-}" ]; then
  python3 -m venv "${TMP}/venv"
  "${TMP}/venv/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r "${ROOT}/.github/actions/modelscan/requirements.txt"
  MODELSCAN="${MODELSCAN:-${TMP}/venv/bin/modelscan}"
  MODEL_SIGNING="${MODEL_SIGNING:-${TMP}/venv/bin/model_signing}"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
scan() {  # <name> <root> <path>; modelscan exit codes 0/1/2 all leave a report
  set +e
  (cd "$2" && ${MODELSCAN} -p "$3" -r json -o "${TMP}/$1.scan.json" --show-skipped > "${TMP}/$1.scan.txt" 2>&1)
  scan_rc=$?
  set -e
  [ -f "${TMP}/$1.scan.json" ] || fail "modelscan $1 rc ${scan_rc}: $(tail -3 "${TMP}/$1.scan.txt")"
}
run() {  # <name> <root> <scan json> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    python3 -I "${REPORT}" --root "$2" --scan "$3" --output "${TMP}/$1.json" --mlbom "${TMP}/$1.mlbom.json" \
    --model-signing-cmd "${MODEL_SIGNING}" "${@:4}" > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
errors() { jq -r '.errors | length' "${TMP}/$1.json"; }
KEY="${TMP}/model-signing.pub"  # the trust anchor lives outside the repository under test
cp "${FIX}/keys/model-signing.pub" "${KEY}"
copy() { rm -rf "${TMP:?}/$1"; cp -r "${FIX}" "${TMP}/$1"; }

echo "== models/: the malicious pickle is CRITICAL, key verification passes, manifest pins hold"
scan models "${FIX}" models
[ "${scan_rc}" -eq 1 ] || fail "modelscan should exit 1 on issues, got ${scan_rc}"
run models "${FIX}" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}"
[ "${rc}" -eq 1 ] || fail "models rc ${rc}: $(cat "${TMP}/models.log")"
grep -q "^::error title=model-scan::models/evil.pkl: CRITICAL: Use of unsafe operator 'system' from module 'posix' (PickleUnsafeOpScan)" "${TMP}/models.log" || fail "critical issue: $(grep evil "${TMP}/models.log")"
[ "$(errors models)" = "1" ] || fail "only the pickle should fail: $(jq -c .errors "${TMP}/models.json")"
[ "$(jq -r '.models["models/signed.pkl"].verified' "${TMP}/models.json")" = "true" ] || fail "signed model verified"
grep -q '^::warning title=model-scan::models/safe.pkl: unsigned (no models/safe.pkl.sig)' "${TMP}/models.log" || fail "unsigned warning"
grep -q '^## Model scan: 4 model(s), 2 manifest entries, 9 ML-BOM component(s), 1 error(s), 3 warning(s)' "${TMP}/models.summary" || fail "summary: $(head -1 "${TMP}/models.summary")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^| `models/signed.pkl` | `[0-9a-f]*` | CLEAN | verified |' "${TMP}/models.summary" || fail "summary row"
[ "$(grep '^model-count=' "${TMP}/models.out" | cut -d= -f2)" = "4" ] || fail "model-count output"
[ "$(jq -r '.notices | length' "${TMP}/models.json")" = "3" ] || fail "one safetensors notice per pickle: $(jq -c .notices "${TMP}/models.json")"
grep -q '^::notice title=model-scan::models/safe.pkl: pickle format runs code on load; prefer a safetensors export' "${TMP}/models.log" || fail "safetensors notice"
grep -q 'weights.safetensors: pickle' "${TMP}/models.log" && fail "no notice for safetensors"
[ "$(jq -r '.models["models/weights.safetensors"].format + " " + .models["models/safe.pkl"].format' "${TMP}/models.json")" = "safetensors pickle" ] || fail "formats"

echo "== ML-BOM: models with hashes, runtime model, MCP server, skill, active agent row (retired row excluded)"
B="${TMP}/models.mlbom.json"
[ "$(jq -r '.bomFormat + " " + .specVersion' "${B}")" = "CycloneDX 1.6" ] || fail "bom header"
[ "$(jq -r '[.components[] | select(.type == "machine-learning-model")] | length' "${B}")" = "5" ] || fail "model components: $(jq -c '[.components[].name]' "${B}")"
[ "$(jq -r '.components[] | select(.name == "signed-demo") | .hashes[0].content' "${B}")" = "$(sha256sum "${FIX}/models/signed.pkl" | cut -d' ' -f1)" ] || fail "manifest model hash"
[ "$(jq -r '.components[] | select(.name == "signed-demo") | .licenses[0].license.id + " " + .externalReferences[0].url' "${B}")" = "Apache-2.0 https://example.com/models/signed-demo" ] || fail "manifest licence and source"
[ "$(jq -r '.components[] | select(.name == "runtime-embedder") | .properties[0].value + " " + .hashes[0].content[0:8]' "${B}")" = "true 53aa5117" ] || fail "runtime model"
[ "$(jq -r '.components[] | select(.name == "runtime-embedder") | .licenses[0].license.id + " " + .modelCard.modelParameters.datasets[0].ref' "${B}")" = "Apache-2.0 data:s2orc" ] || fail "runtime licence and dataset ref"
[ "$(jq -r '.components[] | select(.["bom-ref"] == "data:s2orc") | .type + " " + .licenses[0].license.id + " " + .externalReferences[0].url' "${B}")" = "data ODC-By-1.0 https://github.com/allenai/s2orc" ] || fail "dataset component"
[ "$(jq -r '.components[] | select(.name == "signed-demo") | .properties[] | select(.name == "sparkgeo:format") | .value' "${B}")" = "pickle" ] || fail "format property"
[ "$(jq -r '.components[] | select(.name == "fixture-stdio") | .type + " " + .hashes[0].content[0:12]' "${B}")" = "application 35c62fd256db" ] || fail "mcp server component"
[ "$(jq -r '.components[] | select(.name == ".claude/skills/deploy/SKILL.md") | .type' "${B}")" = "file" ] || fail "skill component"
[ "$(jq -r '[.components[] | select(.["bom-ref"] | startswith("agent:"))] | map(.name) | join(",")' "${B}")" = "Claude Code (developer)" ] || fail "agent rows: $(jq -c '[.components[]["bom-ref"]]' "${B}")"
[ "$(jq -r '.components[] | select(.name == "Claude Code (developer)") | .properties[] | select(.name == "sparkgeo:owner") | .value' "${B}")" = "team-x" ] || fail "agent owner property"

echo "== fail-on-severity critical still fails CRITICAL; a MEDIUM-only report passes at high"
run crit "${FIX}" "${TMP}/models.scan.json" --paths models --fail-on-severity critical
[ "$(errors crit)" = "1" ] || fail "critical threshold"
jq '.issues[0].severity = "MEDIUM"' "${TMP}/models.scan.json" > "${TMP}/medium.scan.json"
run medium "${FIX}" "${TMP}/medium.scan.json" --paths models
[ "${rc}" -eq 0 ] || fail "medium below high must pass: $(jq -c .errors "${TMP}/medium.json")"
[ "$(jq -r '.models["models/evil.pkl"].severity' "${TMP}/medium.json")" = "medium" ] || fail "severity recorded"
run low "${FIX}" "${TMP}/medium.scan.json" --paths models --fail-on-severity low
[ "$(errors low)" = "1" ] || fail "low threshold"

echo "== SavedModel directory without the tensorflow extra is a modelscan error, hashed as one model"
scan tf "${FIX}" tf
run tf "${FIX}" "${TMP}/tf.scan.json"
grep -q "^::error title=model-scan::tf/savedmodel/saved_model.pb: modelscan dependency: To use modelscan.scanners.SavedModelLambdaDetectScan, please install modelscan with tensorflow extras" "${TMP}/tf.log" || fail "dependency error: $(grep saved_model "${TMP}/tf.log")"
[ "$(jq -r '.models["tf/savedmodel"].sha256 | length' "${TMP}/tf.json")" = "64" ] || fail "savedmodel dir hashed"

echo "== tampered signed model fails verification; require-signature fails the unsigned ones"
copy tamper
echo tampered >> "${TMP}/tamper/models/signed.pkl"
run tamper "${TMP}/tamper" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}" --fail-on-severity critical
grep -q '^::error title=model-scan::models/signed.pkl: signature models/signed.pkl.sig did not verify: Verification failed with error: Signature mismatch' "${TMP}/tamper.log" || fail "tamper error: $(grep signed "${TMP}/tamper.log")"
grep -q '^::error title=model-scan::models.json: signed-demo: sha256 [0-9a-f]* does not match the file' "${TMP}/tamper.log" || fail "manifest pin error"
run require "${FIX}" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}" --require-signature --fail-on-severity critical
[ "$(errors require)" = "4" ] || fail "require-signature: 1 pickle + 3 unsigned: $(jq -c .errors "${TMP}/require.json")"
grep -q '^::error title=model-scan::models/safe.pkl: unsigned (no models/safe.pkl.sig); require-signature is on' "${TMP}/require.log" || fail "unsigned error"

echo "== manifest entry without sha256 or with a missing path is an error"
copy manifest
jq '.models[1].sha256 = "" | .models += [{"name": "ghost", "path": "models/ghost.pt", "source": "x", "sha256": "00"}]' "${FIX}/models.json" > "${TMP}/manifest/models.json"
run manifest "${TMP}/manifest" "${TMP}/models.scan.json" --paths models --fail-on-severity critical
grep -q '^::error title=model-scan::models.json: runtime-embedder: no sha256; a model loaded at runtime is pinned by hash' "${TMP}/manifest.log" || fail "unpinned runtime model"
grep -q '^::error title=model-scan::models.json: ghost: path models/ghost.pt is not in the repository' "${TMP}/manifest.log" || fail "ghost path"

echo "== discovery limited to --paths (tf/), plus the manifest's pinned model, hashed where it is and held to the coverage check"
run paths "${FIX}" "" --paths tf --fail-on-severity critical
[ "$(jq -r '.models | keys | join(",")' "${TMP}/paths.json")" = "models/signed.pkl,tf/savedmodel" ] || fail "paths discovery: $(jq -c '.models | keys' "${TMP}/paths.json")"
[ "$(jq -r '[.errors[] | select(test("signed-demo"))] | length' "${TMP}/paths.json")" = "0" ] || fail "pinned model outside paths: $(jq -c .errors "${TMP}/paths.json")"
grep -q '^::error title=model-scan::models/signed.pkl: modelscan did not scan it (not in any modelscan report) and the format can run code on load' "${TMP}/paths.log" \
  || fail "an unscanned manifest-only pickle must fail: $(jq -c .errors "${TMP}/paths.json")"

echo "== repository without models, manifest, lock or inventory passes with an empty ML-BOM"
mkdir -p "${TMP}/empty"
run empty "${TMP}/empty" ""
[ "${rc}" -eq 0 ] || fail "empty rc ${rc}: $(cat "${TMP}/empty.log")"
[ "$(jq -r '.components | length' "${TMP}/empty.mlbom.json")" = "0" ] || fail "empty bom"

echo "== a broken verifier never verifies: missing binary, and a stub that exits 0 without the success line"
run nobin "${FIX}" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}" --fail-on-severity critical --model-signing-cmd /nonexistent/model_signing
grep -q '^::error title=model-scan::models/signed.pkl: signature models/signed.pkl.sig did not verify' "${TMP}/nobin.log" || fail "missing verifier: $(grep signed "${TMP}/nobin.log")"
printf '#!/bin/sh\necho "$@" > "%s/stub.argv"\necho ok\n' "${TMP}" > "${TMP}/stub" && chmod +x "${TMP}/stub"
run stub "${FIX}" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}" --fail-on-severity critical --model-signing-cmd "${TMP}/stub"
[ "$(jq -r '.models["models/signed.pkl"].verified' "${TMP}/stub.json")" = "false" ] || fail "exit 0 without 'Verification succeeded' must not verify"

echo "== sigstore mode passes identity and issuer to model_signing; it needs both"
printf '#!/bin/sh\necho "$@" > "%s/sig.argv"\necho "Verification succeeded"\n' "${TMP}" > "${TMP}/sigstub" && chmod +x "${TMP}/sigstub"
run sigstore "${FIX}" "${TMP}/models.scan.json" --paths models --verify sigstore --identity https://github.com/o/r/.github/workflows/sign.yml@refs/heads/main --identity-provider https://token.actions.githubusercontent.com --fail-on-severity critical --model-signing-cmd "${TMP}/sigstub"
[ "$(cat "${TMP}/sig.argv")" = "verify sigstore models/signed.pkl --signature models/signed.pkl.sig --identity https://github.com/o/r/.github/workflows/sign.yml@refs/heads/main --identity_provider https://token.actions.githubusercontent.com" ] || fail "sigstore argv: $(cat "${TMP}/sig.argv")"
[ "$(jq -r '.models["models/signed.pkl"].verified' "${TMP}/sigstore.json")" = "true" ] || fail "sigstore verified"
run noid "${FIX}" "${TMP}/models.scan.json" --paths models --verify sigstore --identity-provider https://token.actions.githubusercontent.com
[ "${rc}" -eq 2 ] || fail "sigstore without identity rc ${rc}"
grep -q '^::error title=model-scan::verify-signature sigstore needs signature-identity' "${TMP}/noid.log" || fail "identity error"
run nokey "${FIX}" "${TMP}/models.scan.json" --paths models --verify key
[ "${rc}" -eq 2 ] || fail "key without public-key rc ${rc}"

echo "== an unknown modelscan severity fails closed; an issue in an unlisted file is gated without a phantom model"
jq '.issues[0].severity = "INFO"' "${TMP}/models.scan.json" > "${TMP}/info.scan.json"
run info "${FIX}" "${TMP}/info.scan.json" --paths models --fail-on-severity critical
[ "${rc}" -eq 1 ] || fail "unknown severity rc ${rc}"
grep -q '^::error title=model-scan::models/evil.pkl: modelscan severity INFO is not one of low, medium, high, critical' "${TMP}/info.log" || fail "unknown severity: $(grep evil "${TMP}/info.log")"
jq '.issues[0].source = "archive.zip:inner.pkl"' "${TMP}/models.scan.json" > "${TMP}/ghost.scan.json"
run ghostissue "${FIX}" "${TMP}/ghost.scan.json" --paths models --fail-on-severity critical
[ "$(errors ghostissue)" = "1" ] || fail "unlisted-file issue gated: $(jq -c .errors "${TMP}/ghostissue.json")"
[ "$(jq -r '.models | has("models/archive.zip:inner.pkl")' "${TMP}/ghostissue.json")" = "false" ] || fail "phantom model entry"

echo "== manifest and --paths outside the repository are errors; ./ and sha256: prefixes are accepted"
copy prefix
jq '.models[0].path = "./" + .models[0].path | .models[0].sha256 = "sha256:" + .models[0].sha256 | .models += [{"name": "escape", "path": "../models/signed.pkl", "source": "x", "sha256": "00"}]' "${FIX}/models.json" > "${TMP}/prefix/models.json"
run prefix "${TMP}/prefix" "${TMP}/models.scan.json" --paths models --fail-on-severity critical
jq -e '[.errors[] | select(test("signed-demo"))] | length == 0' "${TMP}/prefix.json" > /dev/null || fail "./ and sha256: prefix: $(jq -c .errors "${TMP}/prefix.json")"
grep -q '^::error title=model-scan::models.json: escape: path ../models/signed.pkl is outside the repository' "${TMP}/prefix.log" || fail "manifest escape"
run escape "${FIX}" "" --paths ../
[ "${rc}" -eq 2 ] || fail "--paths ../ rc ${rc}"

echo "== signature policy: require needs verify; a key inside the repository is refused; a pinned model's deleted .sig is an error"
run reqnoverify "${FIX}" "${TMP}/models.scan.json" --paths models --require-signature
[ "${rc}" -eq 2 ] || fail "require without verify rc ${rc}"
grep -q '^::error title=model-scan::require-signature needs verify-signature sigstore or key' "${TMP}/reqnoverify.log" || fail "require without verify message"
run inkey "${FIX}" "${TMP}/models.scan.json" --paths models --verify key --public-key keys/model-signing.pub
[ "${rc}" -eq 2 ] || fail "in-repository key rc ${rc}"
grep -q '^::error title=model-scan::public-key is inside the repository under test' "${TMP}/inkey.log" || fail "in-repository key message"
copy nosig
rm "${TMP}/nosig/models/signed.pkl.sig"
run nosig "${TMP}/nosig" "${TMP}/models.scan.json" --paths models --verify key --public-key "${KEY}" --fail-on-severity critical
grep -q '^::error title=model-scan::models/signed.pkl: unsigned (no models/signed.pkl.sig); it is in models.json and verify-signature is on' "${TMP}/nosig.log" || fail "deleted sig of a pinned model: $(grep signed "${TMP}/nosig.log")"

echo "== coverage: archive members map to their model; unscanned code-capable formats fail; non-pickle .bin is not a model"
jq '.issues[0].source = "signed.pkl:archive/data.pkl"' "${TMP}/models.scan.json" > "${TMP}/member.scan.json"
run member "${FIX}" "${TMP}/member.scan.json" --paths models --fail-on-severity critical
[ "$(jq -r '.models["models/signed.pkl"].severity + " " + (.models | keys | map(select(contains(":"))) | length | tostring)' "${TMP}/member.json")" = "critical 0" ] || fail "archive member mapping: $(jq -c '.models | keys' "${TMP}/member.json")"
copy cover
printf 'not hdf5' > "${TMP}/cover/models/legacy.hdf5"
printf 'not onnx' > "${TMP}/cover/models/vec.onnx"
printf 'firmware' > "${TMP}/cover/models/fw.bin"
scan cover "${TMP}/cover" models
run cover "${TMP}/cover" "${TMP}/cover.scan.json" --paths models --fail-on-severity critical
grep -q '^::error title=model-scan::models/legacy.hdf5: modelscan did not scan it (SCAN_NOT_SUPPORTED) and the format can run code on load' "${TMP}/cover.log" || fail "unscanned hdf5: $(grep legacy "${TMP}/cover.log")"
[ "$(jq -r '[.errors[] | select(test("vec.onnx|fw.bin"))] | length' "${TMP}/cover.json")" = "0" ] || fail "onnx and non-pickle .bin are not gated: $(jq -c .errors "${TMP}/cover.json")"
[ "$(jq -r '.models | has("models/fw.bin")' "${TMP}/cover.json")" = "false" ] || fail "fw.bin listed as a model"
[ "$(jq -r '.components[] | select(.name == "vec.onnx") | .properties[] | select(.name == "sparkgeo:modelscan") | .value' "${TMP}/cover.mlbom.json")" = "not-scanned" ] || fail "onnx labelled not-scanned"

echo "== every pickle-capable extension modelscan opens is gated; a payload it cannot finish parsing fails"
copy pickles
python3 -I -c 'import sys; d = open(sys.argv[1], "rb").read(); open(sys.argv[2], "wb").write(d[:d.index(b"R") + 1] + b"\xff")' \
  "${FIX}/models/evil.pkl" "${TMP}/pickles/models/trunc.dill"
printf 'name,value\n' > "${TMP}/pickles/models/table.data"
cp "${FIX}/models/safe.pkl" "${TMP}/pickles/models/model.dat"
# not-a-pickle at position 0 is a data file only for an uncompressed .bin/.dat/.data
printf 'name,value\n' > "${TMP}/pickles/models/text.pkl"
gzip -c "${FIX}/models/evil.pkl" > "${TMP}/pickles/models/packed.dat"
scan pickles "${TMP}/pickles" models
run pickles "${TMP}/pickles" "${TMP}/pickles.scan.json" --paths models --fail-on-severity critical
grep -q '^::error title=model-scan::models/trunc.dill: modelscan pickle_genops' "${TMP}/pickles.log" || fail "truncated .dill payload: $(grep trunc "${TMP}/pickles.log")"
grep -q '^::error title=model-scan::models/trunc.dill: modelscan did not scan it' "${TMP}/pickles.log" || fail "unscanned .dill"
[ "$(jq -r '.models | has("models/table.data")' "${TMP}/pickles.json")" = "false" ] || fail "a .data file that is not a pickle is not a model"
[ "$(jq -r '[.errors[] | select(test("table.data"))] | length' "${TMP}/pickles.json")" = "0" ] || fail "table.data gated: $(jq -c .errors "${TMP}/pickles.json")"
[ "$(jq -r '.models["models/model.dat"].format + " " + (.models["models/model.dat"].scanned | tostring)' "${TMP}/pickles.json")" = "pickle true" ] || fail ".dat pickle discovered and scanned"
[ "$(jq -r '[.errors[] | select(test("text.pkl"))] | length' "${TMP}/pickles.json")" != "0" ] || fail "unreadable .pkl passed as a data file"
[ "$(jq -r '[.errors[] | select(test("packed.dat"))] | length' "${TMP}/pickles.json")" != "0" ] || fail "gzip-packed .dat passed as a data file"

echo "== annotations escape newlines in file names"
copy nl
cp "${FIX}/models/safe.pkl" "${TMP}/nl/models/$(printf 'x\n::notice::forged.pkl')"
run nl "${TMP}/nl" "" --paths models --fail-on-severity critical
grep -q '^::notice::forged' "${TMP}/nl.log" && fail "a newline in a file name started a workflow command"
grep -q 'x%0A::notice::forged.pkl: unsigned' "${TMP}/nl.log" || fail "escaped name: $(grep forged "${TMP}/nl.log" | head -2)"

echo "== report.py runs from the reusable workflow's sparse checkout (modelscan + ai-inventory only)"
mkdir -p "${TMP}/sparse/.github/actions"
cp -r "${ROOT}/.github/actions/modelscan" "${ROOT}/.github/actions/ai-inventory" "${TMP}/sparse/.github/actions/"
REPORT="${TMP}/sparse/.github/actions/modelscan/report.py" run sparse "${FIX}" "${TMP}/models.scan.json" --paths models --fail-on-severity critical
[ "$(errors sparse)" = "1" ] || fail "sparse report.py: $(tail -3 "${TMP}/sparse.log")"

echo "all modelscan checks passed"
