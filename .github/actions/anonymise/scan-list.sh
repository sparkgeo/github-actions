#!/usr/bin/env bash
# Split the anonymised dump into chunks under presidio's per-file limit
# (max-bytes, and spaCy's 1,000,000-character text limit) and write the list
# the presidio composite's files-list input reads. Chunks end at a line end
# unless one line is longer than the chunk (see the seam files below).
# Usage: scan-list.sh <anonymised.sql> <out dir> [chunk bytes, default 900000]
set -euo pipefail
DUMP="$1"; DIR="$2"; BYTES="${3:-900000}"
rm -rf "${DIR}"
mkdir -p "${DIR}/chunks"
split -C "${BYTES}" -d -a 5 --additional-suffix=.sql "${DUMP}" "${DIR}/chunks/part-"
# split -C cuts a line longer than BYTES across chunks. Each such cut also gets
# a seam file (the last and first OVERLAP bytes either side), so a value on the
# cut is scanned whole; a value found next to the cut can be reported twice.
OVERLAP=4096
mapfile -t parts < <(find "${DIR}/chunks" -name 'part-*.sql' | sort)
for ((i = 0; i + 1 < ${#parts[@]}; i++)); do
  if [ -n "$(tail -c 1 "${parts[i]}")" ]; then  # no trailing newline: the chunk ends mid-line
    { tail -c "${OVERLAP}" "${parts[i]}"; head -c "${OVERLAP}" "${parts[i + 1]}"; } > "${DIR}/chunks/seam-$(printf '%05d' "${i}").sql"
  fi
done
find "${DIR}/chunks" -name '*.sql' | sort > "${DIR}/files.txt"
[ -s "${DIR}/files.txt" ] || { echo "::error title=anonymise::nothing to scan in ${DUMP}"; exit 1; }
echo "scan list: $(wc -l < "${DIR}/files.txt") chunk(s) of ${DUMP}"
