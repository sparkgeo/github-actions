#!/usr/bin/env bash
# checkov skips the helm and kustomize frameworks silently when the helm or
# kustomize binary is not on PATH (#284), so a chart would pass unscanned.
# Fail when FRAMEWORKS asks for one, DIRECTORY holds a chart or overlay
# outside hidden directories (checkov skips those), and the binary is
# missing. Inputs via env: FRAMEWORKS (comma-separated), DIRECTORY.
set -euo pipefail
for fw in ${FRAMEWORKS//,/ }; do
  case "${fw}" in
    helm) names=(-name Chart.yaml) ;;
    kustomize) names=(-name kustomization.yaml -o -name kustomization.yml -o -name Kustomization) ;;
    *) continue ;;
  esac
  command -v "${fw}" > /dev/null && continue
  found="$(find "${DIRECTORY}" -mindepth 1 -name '.?*' -prune -o -type f \( "${names[@]}" \) -print -quit)"
  if [ -n "${found}" ]; then
    echo "::error title=checkov::frameworks asks for ${fw} and '${found}' exists, but the ${fw} binary is not on PATH, so checkov would skip it; install ${fw} before this step"
    exit 1
  fi
done
