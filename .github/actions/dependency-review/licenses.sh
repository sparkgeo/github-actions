#!/usr/bin/env bash
# Prints the allow-licenses list for dependency-review-action. The only copy of
# the docs/license-policy.md classes; tests/dependency-review/run.sh checks the
# doc and examples/license.pre-commit-config.yaml against it.
#   ALLOW        caller's list; empty, or only spaces and commas, means ALLOWED
#   WITH_NOTICE  "true" appends the allowed-with-notice class
set -euo pipefail

ALLOWED="MIT, MIT-0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, ISC, Unlicense, CC0-1.0, Zlib, BSL-1.0, PSF-2.0, Python-2.0, PostgreSQL, Unicode-DFS-2016"
# LGPL-2.1 and LGPL-3.0 are deprecated SPDX ids that packages still publish.
NOTICE="MPL-2.0, LGPL-2.1, LGPL-2.1-only, LGPL-2.1-or-later, LGPL-3.0, LGPL-3.0-only, LGPL-3.0-or-later, EPL-1.0, EPL-2.0, CDDL-1.0, CDDL-1.1, OFL-1.1, CC-BY-4.0"

[ "${1:-}" = --classes ] && { printf '%s\n%s\n' "$ALLOWED" "$NOTICE"; exit 0; }

list="${ALLOW:-}"
[ -n "${list//[[:space:],]/}" ] || list="$ALLOWED"
[ "${WITH_NOTICE:-false}" = true ] && list="$list, $NOTICE"
printf '%s\n' "$list"
