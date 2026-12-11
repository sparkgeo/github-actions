#!/usr/bin/env bash
# Prints every string under an `image` key, at any depth of every document in
# a rendered manifest, parsed as YAML (quoted keys, `image :`, JSON documents,
# Lists and complex keys included). Exits non-zero if the file does not parse.
#   images.sh <yq> <manifest>
set -euo pipefail
"$1" ea -o=json -I=0 '.' "$2" | jq -r '.. | objects | .image? | strings'
