#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir nix
cp "$root/nix/release.json" nix/
update="$root/scripts/update-nix-release.py"

# Missing platforms and malformed tags must never partially update the pins.
for target in {x86_64,aarch64}-unknown-linux-gnu x86_64-apple-darwin; do
  echo "$target" > "vaultwarden-cli-$target.tar.gz"
done
if "$update" test/fork v1.2.3 . 2>/dev/null; then exit 1; fi
echo aarch64-apple-darwin > vaultwarden-cli-aarch64-apple-darwin.tar.gz
if "$update" test/fork latest . 2>/dev/null; then exit 1; fi
cmp "$root/nix/release.json" nix/release.json

"$update" test/fork v1.2.3 .
jq -e '.repository == "test/fork" and .version == "1.2.3" and (.artifacts | length) == 4' nix/release.json >/dev/null
for system in {aarch64,x86_64}-{darwin,linux}; do
  case "$system" in
    *-darwin) target="${system%-*}-apple-darwin" ;;
    *-linux) target="${system%-*}-unknown-linux-gnu" ;;
  esac
  hash=$(nix hash file "vaultwarden-cli-$target.tar.gz")
  jq -e --arg system "$system" --arg target "$target" --arg hash "$hash" \
    '.artifacts[$system] == {target: $target, hash: $hash}' nix/release.json >/dev/null
done
