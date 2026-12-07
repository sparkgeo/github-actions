#!/usr/bin/env bash
# Turns conftest JSON output into annotations, a job summary and step outputs.
# fail-on-severity follows docs/gate-policy.md: a deny maps to high and a warn
# to medium, so critical|high block on denies, medium|low also on warnings,
# and none reports only. Whatever the threshold, the gate exits 1 when a
# target failed to render (RENDER_FAILED=1) or nothing was evaluated, and 2
# when the results file is missing.
#
# Env: RESULTS (conftest -o json file), RENDER_DIR (prefix stripped from
# filenames to recover the chart/overlay path), FAIL_ON (fail-on-severity,
# default high), RENDER_FAILED (0|1, from the render step).
set -euo pipefail

: "${RESULTS:?}" "${RENDER_DIR:?}"
case "${FAIL_ON:-high}" in
  critical|high)       block_deny=true;  block_warn=false ;;  # policy levels top out at deny
  medium|moderate|low) block_deny=true;  block_warn=true ;;
  none)                block_deny=false; block_warn=false ;;
  *) echo "::error title=k8s-policy::invalid fail-on-severity '${FAIL_ON}'"; exit 1 ;;
esac
[ -f "${RESULTS}" ] || { echo "::error title=k8s-policy::results file not found: ${RESULTS}"; exit 2; }

# filename -> target: strip "<RENDER_DIR>/" and the "/helm.yaml" | "/kustomize.yaml" leaf.
# Workflow-command escaping: m for the message, p for a property (title).
# shellcheck disable=SC2016  # jq program, not shell
JQ_DEFS='def target: .filename | ltrimstr($prefix) | sub("/(helm|kustomize)\\.yaml$"; "");
  def m: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
  def p: m | gsub(":"; "%3A") | gsub(","; "%2C");
  def cell: tostring | gsub("\\|"; "\\|") | gsub("[\r\n]+"; " ");'

deny_count="$(jq '[.[] | .failures[]?] | length' "${RESULTS}")"
warn_count="$(jq '[.[] | .warnings[]?] | length' "${RESULTS}")"
targets="$(jq '[.[].filename] | unique | length' "${RESULTS}")"

# Annotations: one per finding, job-level (rendered output has no source lines).
jq -r --arg prefix "${RENDER_DIR%/}/" "${JQ_DEFS}"'
  .[] | target as $t
  | (.failures[]? | "::error title=k8s-policy \($t | p)::\(.msg | m)"),
    (.warnings[]? | "::warning title=k8s-policy \($t | p)::\(.msg | m)")' "${RESULTS}"

# Summary: findings first, then a pass row per target with none. conftest
# --all-namespaces reports one entry per namespace, so group by file first.
{
  echo "## K8s Policy (conftest)"
  echo
  echo "| Target | Result | Message |"
  echo "|---|---|---|"
  jq -r --arg prefix "${RENDER_DIR%/}/" "${JQ_DEFS}"'
    (.[] | target as $t
      | (.failures[]? | "| \($t | cell) | deny | \(.msg | cell) |"),
        (.warnings[]? | "| \($t | cell) | warn | \(.msg | cell) |")),
    (group_by(.filename)[]
      | select([.[] | (.failures // []), (.warnings // []) | length] | add == 0)
      | "| \(.[0] | target | cell) | pass | |")' "${RESULTS}"
} >> "${GITHUB_STEP_SUMMARY}"

{
  echo
  echo "Denied: ${deny_count} · Warnings: ${warn_count}"
} >> "${GITHUB_STEP_SUMMARY}"
{
  echo "deny-count=${deny_count}"
  echo "warn-count=${warn_count}"
} >> "${GITHUB_OUTPUT}"

if [ "${RENDER_FAILED:-0}" != "0" ]; then
  echo "::error title=k8s-policy::one or more charts or overlays failed to render; see the errors above"
  exit 1
fi
if [ "${targets}" -eq 0 ]; then
  echo "::error title=k8s-policy::no charts or overlays found; check charts-dir and kustomize-dir"
  exit 1
fi
if [ "${block_deny}" = true ] && [ "${deny_count}" -gt 0 ]; then
  echo "::error title=k8s-policy::${deny_count} policy violation(s)"
  exit 1
fi
if [ "${block_warn}" = true ] && [ "${warn_count}" -gt 0 ]; then
  echo "::error title=k8s-policy::${warn_count} policy warning(s) at fail-on-severity ${FAIL_ON}"
  exit 1
fi
echo "k8s-policy: no blocking findings (denied ${deny_count}, warnings ${warn_count})"
