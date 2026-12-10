#!/usr/bin/env bash
# Runs one prowler scan for the prowler composite (issue #78). Inputs come
# from the environment: PROVIDER, COMPLIANCE, SERVICES, REGIONS, OUT, NAME,
# IMAGE. With DRY_RUN=1 it validates them and prints the prowler arguments,
# one per line, without running docker (tests/prowler/run.sh).
set -euo pipefail
err() { echo "::error title=prowler::$*"; exit 1; }

[ "${PROVIDER}" = "aws" ] || err "provider '${PROVIDER}' is not supported yet; use aws"
case "${IMAGE}" in *@sha256:*) ;; *) err "image must be pinned by digest (…@sha256:…)" ;; esac
[[ "${NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || err "report-name must start with a letter or digit and hold only letters, digits, '.', '_' and '-'"
if [ -n "${COMPLIANCE}" ] && [ -n "${SERVICES}" ]; then err "set compliance or services, not both"; fi

# Each value becomes one argument; refuse anything that could read as a
# flag or a path. Values may be separated by spaces, commas or newlines.
args=(aws -M csv json-ocsf html -o /home/prowler/output -F "${NAME}" --ignore-exit-code-3 --no-banner)
add() {
  local flag="$1" v
  local -a vals=()
  IFS=$', \t\n' read -r -d '' -a vals <<< "$2" || true
  [ "${#vals[@]}" -gt 0 ] || return 0
  for v in "${vals[@]}"; do
    [[ "${v}" =~ ^[a-z0-9][a-z0-9_.-]*$ ]] || err "invalid ${flag#--} value '${v}'"
  done
  args+=("${flag}" "${vals[@]}")
}
add --compliance "${COMPLIANCE}"
add --service "${SERVICES}"
add --region "${REGIONS}"

if [ "${DRY_RUN:-0}" = 1 ]; then
  printf '%s\n' "${args[@]}"
  exit 0
fi

# The image runs as uid 1000; the runner user differs.
mkdir -p "${OUT}"
chmod 0777 "${OUT}"
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -e AWS_REGION -e AWS_DEFAULT_REGION \
  -v "${OUT}:/home/prowler/output" \
  "${IMAGE}" "${args[@]}"

# prowler logs an API error per check and carries on, so credentials that
# expire mid-scan leave a short report that looks clean. They can only be
# expired now if they expired during the scan.
if ! command -v aws > /dev/null; then
  echo "::warning title=prowler::the aws CLI is not on this runner, so expired credentials cannot be detected; the report may be incomplete"
elif ! aws sts get-caller-identity > /dev/null 2>&1; then
  err "the AWS credentials expired during the scan, so its findings are incomplete; raise role-duration-seconds (and the role's maximum session duration) or scan fewer regions"
fi

# prowler writes nothing, or an empty file, when the run has no findings
# (for example no Bedrock or SageMaker resources in the account).
ocsf="${OUT}/${NAME}.ocsf.json"
[ -s "${ocsf}" ] || echo '[]' > "${ocsf}"
echo "ocsf=${ocsf}" >> "${GITHUB_OUTPUT}"
