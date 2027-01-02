#!/usr/bin/env bash
set -euo pipefail

nix flake check --no-build --no-update-lock-file
nix run --no-update-lock-file . -- unlock --help

# Pin updates only change the downloaded binaries.
if [[ ${PIN_ONLY:-false} == true ]]; then
  exit 0
fi

nix develop --no-update-lock-file "$@" -c cargo build --locked --release
./target/release/vaultwarden-cli unlock --help
