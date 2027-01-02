#!/usr/bin/env bash
set -euo pipefail

scope="$(pwd)/scripts/ci-scope.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q
git config user.name CI
git config user.email ci@example.invalid
mkdir docs nix src
echo code > src/lib.rs
git add .
git commit -qm base
export BASE_SHA
BASE_SHA=$(git rev-parse HEAD)

check() {
  local actual
  git add .
  git commit --allow-empty -qm "$1"
  actual=$("$scope")
  if [[ $actual != "$1" ]]; then
    echo "Expected $1 checks, got $actual" >&2
    exit 1
  fi
}

check full
touch README.md 'docs/with space.md'
check docs
BASE_SHA=unavailable check full
BASE_SHA='' check full
touch nix/release.json
check pin
BASE_SHA=$(git rev-parse HEAD)
mv src/lib.rs docs/renamed.md
check full
BASE_SHA=$(git rev-parse HEAD)
touch flake.lock
check full
BASE_SHA=$(git rev-parse HEAD)
touch .unknown
check full
