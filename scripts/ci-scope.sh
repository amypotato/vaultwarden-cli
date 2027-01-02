#!/usr/bin/env bash
set -euo pipefail

# Schedules, manual runs, new branches and missing history get all checks.
if [[ -z ${BASE_SHA:-} ]] || ! git cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
  echo full
  exit 0
fi

# Compare the PR merge commit to its base, or a push to its previous tip.
# Include both sides of renames so moving source into docs cannot hide a deletion.
git diff --name-only --no-renames -z "$BASE_SHA" HEAD -- | (
  scope=
  while IFS= read -r -d '' path; do
    [[ $scope == full ]] && continue
    case "$path" in
      README.md|docs/*.md) scope=${scope:-docs} ;;
      nix/release.json) scope=pin ;;
      *) scope=full ;;
    esac
  done
  echo "${scope:-full}"
)
