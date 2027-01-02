#!/usr/bin/env bash
set -euo pipefail

nix flake check --no-build --no-update-lock-file
nix run --no-update-lock-file . -- unlock --help

nix develop --no-update-lock-file "$@" -c cargo build --locked --release
./target/release/vaultwarden-cli unlock --help
