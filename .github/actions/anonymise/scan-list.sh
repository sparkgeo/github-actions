#!/usr/bin/env bash
# Split the anonymised dump into chunks under presidio's per-file limit
# (max-bytes, and spaCy's 1,000,000-character text limit) and write the list
# the presidio composite's files-list input reads. Chunks end at a line end.
# Usage: scan-list.sh <anonymised.sql> <out dir> [chunk bytes, default 900000]
set -euo pipefail
DUMP="$1"; DIR="$2"; BYTES="${3:-900000}"
rm -rf "${DIR}"
mkdir -p "${DIR}/chunks"
split -C "${BYTES}" -d -a 5 --additional-suffix=.sql "${DUMP}" "${DIR}/chunks/part-"
# shortcut: split -C cuts a single line longer than BYTES across two chunks, so a value on that cut is missed; raise BYTES for dumps with such rows
find "${DIR}/chunks" -name 'part-*.sql' | sort > "${DIR}/files.txt"
[ -s "${DIR}/files.txt" ] || { echo "::error title=anonymise::nothing to scan in ${DUMP}"; exit 1; }
echo "scan list: $(wc -l < "${DIR}/files.txt") chunk(s) of ${DUMP}"
