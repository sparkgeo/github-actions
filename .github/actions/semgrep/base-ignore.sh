#!/usr/bin/env bash
# On a pull request every .semgrepignore is written by the PR itself, so a PR
# could hide its own files from the gate. This resets each one in the work
# tree to the base commit's copy and deletes the ones the base lacks.
#   base-ignore.sh <base-sha>
# The base tree comes from git when the commit is present (fetch-depth: 0),
# else from the GitHub API (GH_TOKEN, GITHUB_REPOSITORY), as a shallow PR
# checkout holds only the merge commit.
set -euo pipefail
base="$1"
err() { echo "::error title=semgrep::$*" >&2; exit 1; }
[[ "${base}" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || err "base SHA '${base}' is not a commit id"
top="$(git rev-parse --show-toplevel)" || err "not a git work tree, so .semgrepignore cannot be checked against the base commit"
top="$(realpath -- "${top}")"
cd "${top}"

if git cat-file -e "${base}^{commit}" 2>/dev/null; then
  list() { git ls-tree -r --name-only "${base}" | grep -E '(^|/)\.semgrepignore$' || true; }
  get() { git show "${base}:$1"; }
else
  [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ] || err "base commit ${base} is not checked out and GH_TOKEN/GITHUB_REPOSITORY are unset"
  tree="$(gh api "repos/${GITHUB_REPOSITORY}/git/trees/${base}?recursive=1")" || err "cannot read the base tree ${base}"
  [ "$(jq -r '.truncated' <<< "${tree}")" = false ] || err "base tree listing is truncated; check out with fetch-depth: 0"
  list() { jq -r '.tree[] | select(.type == "blob") | .path | select(test("(^|/)\\.semgrepignore$"))' <<< "${tree}"; }
  get() { gh api -H 'Accept: application/vnd.github.raw' "repos/${GITHUB_REPOSITORY}/contents/$(jq -rn --arg p "$1" '$p | split("/") | map(@uri) | join("/")')?ref=${base}"; }
fi

mapfile -t keep < <(list)
# Any type but a directory: a symlinked .semgrepignore is read like a file.
while IFS= read -r -d '' f; do
  f="${f#./}"
  if ! grep -qxF -- "${f}" <<< "$(printf '%s\n' "${keep[@]}")"; then
    rm -f -- "${f}"
    echo "::notice title=semgrep::${f} is not in the base commit, so it is not applied to this PR's scan"
  fi
done < <(find . \( -path ./.git -o -path ./.sparkgeo-github-actions \) -prune -o -name .semgrepignore ! -type d -print0)
for f in "${keep[@]}"; do
  d="$(dirname -- "${f}")"
  # A PR can turn a directory into a symlink; never write through it.
  case "$(realpath -m -- "${d}")/" in "${top}"/*) ;; *) err "${d} leaves the work tree in this PR; refusing to restore ${f}" ;; esac
  [ ! -L "${d}" ] || err "${d} is a symlink in this PR; refusing to restore ${f}"
  mkdir -p -- "${d}"
  rm -f -- "${f}"
  # shellcheck disable=SC2094  # get reads the base commit, not the work tree
  get "${f}" > "${f}"
done
