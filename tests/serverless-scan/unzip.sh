#!/usr/bin/env bash
# Runs serverless-scan.yml's "Collect deployment packages" step on crafted
# zips: a clean one unpacks; absolute, '..' and symlink members fail the step
# and write nothing outside the destination.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WF="${HERE}/../../.github/workflows/serverless-scan.yml"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# The step's run block: the lines after its "run: |", dedented, up to the next step.
awk '/^      - name: Collect deployment packages$/ { s = 1; next }
     s && /^        run: \|$/ { r = 1; next }
     r && /^      - / { exit }
     r { sub(/^          /, ""); print }' "${WF}" > "${TMP}/step.sh"
grep -q 'python3 -I' "${TMP}/step.sh" || fail "could not extract the collect step from ${WF}"

mkzip() {  # <zip> <member> [symlink-target]: one member, a symlink when a target is given
  python3 -I - "$@" <<'PY'
import stat, sys, zipfile
path, member = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(path, "w") as z:
    info = zipfile.ZipInfo(member)
    if len(sys.argv) > 3:
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, sys.argv[3])
    else:
        info.external_attr = (stat.S_IFREG | 0o644) << 16
        z.writestr(info, "x")
PY
}

run_step() {  # <case>: run the step in $TMP/<case> on pkg/*.zip
  local d="${TMP}/$1"
  mkdir -p "${d}/temp"
  (cd "${d}" && GLOBS='pkg/*.zip' RUNNER_TEMP="${d}/temp" GITHUB_OUTPUT="${d}/out" bash "${TMP}/step.sh")
}

echo "== clean zip unpacks"
mkdir -p "${TMP}/ok/pkg"; mkzip "${TMP}/ok/pkg/fn.zip" "lib/handler.py"
run_step ok > /dev/null || fail "clean zip failed the step"
grep -qx 'packages=1' "${TMP}/ok/out" || fail "clean zip: $(cat "${TMP}/ok/out")"
[ -f "${TMP}/ok/temp/packages/pkg_fn/lib/handler.py" ] || fail "clean zip: member not extracted"

for c in 'abs|/abs-escape' 'dotdot|../dotdot-escape' 'link|evil|..'; do
  IFS='|' read -r name member target <<< "${c}"
  echo "== ${name} member refused"
  mkdir -p "${TMP}/${name}/pkg"
  mkzip "${TMP}/${name}/pkg/fn.zip" "${member}" ${target:+"${target}"}
  if out="$(run_step "${name}" 2>&1)"; then fail "${name}: step passed"; fi
  grep -q '::error title=serverless-scan::' <<< "${out}" || fail "${name}: no error annotation: ${out}"
  [ ! -e "${TMP}/${name}/temp/packages/pkg_fn" ] || fail "${name}: destination created"
  [ -z "$(find "${TMP}" -name '*-escape' -print -quit)" ] || fail "${name}: wrote outside the destination"
done

echo "OK"
