#!/usr/bin/env bash
# checkov skips the helm and kustomize frameworks silently when their tool is
# missing (#284), so a chart would pass unscanned. Fail when FRAMEWORKS asks
# for one (or for all), DIRECTORY holds a chart or overlay outside hidden
# directories (checkov skips those), and the tool is not usable: helm needs
# helm v3 or later on PATH; kustomize needs kustomize or kubectl, either of
# which checkov uses. Inputs via env: FRAMEWORKS (comma-separated), DIRECTORY.
set -euo pipefail
want=()
for fw in ${FRAMEWORKS//,/ }; do
  case "${fw}" in
    all) want+=(helm kustomize) ;;
    helm|kustomize) want+=("${fw}") ;;
  esac
done
for fw in ${want[@]+"${want[@]}"}; do
  case "${fw}" in
    helm)
      names=(-name Chart.yaml)
      [[ "$(helm version --short 2> /dev/null || true)" =~ ^v([3-9]|[1-9][0-9])\. ]] && continue ;;
    kustomize)
      # The two names checkov 3.3.25 scans.
      names=(-name kustomization.yaml -o -name kustomization.yml)
      { command -v kustomize || command -v kubectl; } > /dev/null && continue ;;
  esac
  found="$(find "${DIRECTORY}" -mindepth 1 -name '.?*' -prune -o -type f \( "${names[@]}" \) -print -quit)"
  if [ -n "${found}" ]; then
    # The path comes from the PR: escape it as workflow-command data.
    found="${found//'%'/%25}"; found="${found//$'\r'/%0D}"; found="${found//$'\n'/%0A}"
    echo "::error title=checkov::frameworks asks for ${fw} and '${found}' exists, but no usable ${fw} is on PATH (helm v3+; kustomize or kubectl), so checkov would skip it. Run on a runner that has it (runs-on), or remove ${fw} from frameworks"
    exit 1
  fi
done
