#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 && ! ( $# == 3 && $3 == --inspect-only ) ]]; then
  echo "Usage: $0 TARGET BINARY [--inspect-only]" >&2
  exit 2
fi

case "$1" in
  x86_64-apple-darwin) arch=x86_64; minimum=10.15 ;;
  aarch64-apple-darwin) arch=arm64; minimum=11.0 ;;
  *) echo "Unsupported macOS target $1" >&2; exit 2 ;;
esac
binary="$2"

xcrun lipo "$binary" -verify_arch "$arch"
actual="$(xcrun vtool -show-build "$binary" | awk '$1 == "minos" {print $2}')"
if [[ "$actual" != "$minimum" && "$actual" != "$minimum.0" ]]; then
  echo "Expected macOS $minimum for $arch, found ${actual:-no deployment target}" >&2
  exit 1
fi

if [[ ${3:-} == --inspect-only ]]; then
  exit 0
fi

# Launch outside Cargo so its library search paths cannot mask a missing Swift runtime.
env -i HOME="$HOME" PATH=/usr/bin:/bin "$binary" unlock --help >/dev/null
