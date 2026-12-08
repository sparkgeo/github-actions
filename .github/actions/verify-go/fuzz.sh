#!/usr/bin/env bash
# Per-PR fuzz: runs every Fuzz* target in fuzzcover.json for FUZZ_TIME each,
# one after another, until FUZZ_BUDGET seconds of wall clock are spent (the
# rest are listed in fuzz-skipped.txt). Run from the module root.
# Writes fuzz-run.txt ("<pkg> <target>" per target run), fuzz-status.txt
# ("<pkg> <target> <rc>"), go-fuzz.txt (all output), crashers.txt (files new
# under testdata/fuzz) and crashers/. A non-zero rc with no crasher (a failing
# seed, a build error, the safety timeout) is reported by go.py, not hidden.
# Usage: fuzz.sh ART_DIR FUZZ_TIME
set -euo pipefail
ART="$1"; FUZZ_TIME="$2"; BUDGET="${FUZZ_BUDGET:-900}"
# safety timeout: the fuzz time plus build headroom; go test enforces -fuzztime itself
case "${FUZZ_TIME}" in
  *[0-9]s) secs="${FUZZ_TIME%s}" ;;
  *[0-9]m) secs=$(( ${FUZZ_TIME%m} * 60 )) ;;
  *[0-9]h) secs=$(( ${FUZZ_TIME%h} * 3600 )) ;;
  *[0-9]x) secs=300 ;;  # an iteration count: no wall-clock bound from go test
  *) secs="" ;;
esac
[[ "${secs}" =~ ^[0-9]+$ ]] || { echo "::error title=verify-go::fuzz-time '${FUZZ_TIME}' is not Ns, Nm, Nh or Nx"; exit 2; }
limit=$(( secs + 300 ))
list() { find . -path '*/testdata/fuzz/*' -type f -not -path './vendor/*' | sed 's#^\./##' | sort; }
list > "${ART}/corpus-before.txt"
: > "${ART}/fuzz-run.txt"; : > "${ART}/fuzz-status.txt"; : > "${ART}/fuzz-skipped.txt"; : > "${ART}/go-fuzz.txt"
start=${SECONDS}
while read -r pkg t; do
  if (( SECONDS - start >= BUDGET )); then echo "${pkg} ${t}" >> "${ART}/fuzz-skipped.txt"; continue; fi
  echo "${pkg} ${t}" >> "${ART}/fuzz-run.txt"
  echo "== ${pkg} ${t}" >> "${ART}/go-fuzz.txt"
  rc=0
  timeout "${limit}" go test -run='^$' -fuzz="^${t}\$" -fuzztime="${FUZZ_TIME}" "./${pkg}" >> "${ART}/go-fuzz.txt" 2>&1 || rc=$?
  echo "${pkg} ${t} ${rc}" >> "${ART}/fuzz-status.txt"
done < <(jq -r '.[] | .dir as $d | .fuzz_targets[] | "\($d) \(.)"' "${ART}/fuzzcover.json")
list | comm -13 "${ART}/corpus-before.txt" - > "${ART}/crashers.txt"
while IFS= read -r c; do mkdir -p "${ART}/crashers/$(dirname "${c}")"; cp "${c}" "${ART}/crashers/${c}"; done < "${ART}/crashers.txt"
echo "  $(wc -l < "${ART}/fuzz-run.txt") target(s) fuzzed, $(wc -l < "${ART}/fuzz-skipped.txt") skipped over the ${BUDGET}s budget, $(wc -l < "${ART}/crashers.txt") crasher(s)"
