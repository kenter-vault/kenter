#!/usr/bin/env bash
# Installs the pinned nargo and bb (see noir-toolchain) and prints the
# directory they are in. Linux x86-64 only: neither tool has a Windows build,
# so on Windows run the scripts here under WSL. build.sh and prove.sh call
# this themselves.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/noir-toolchain"
[ "$(uname -s)_$(uname -m)" = "Linux_x86_64" ] || { echo "toolchain.sh: Linux x86-64 only" >&2; exit 1; }
DEST="${KENTER_NOIR_HOME:-$HOME/.kenter-noir}/noir-$NOIR_VERSION-bb-$BB_VERSION"

get() { # url sha
  local tmp; tmp="$(mktemp)"
  curl -fsSL -o "$tmp" "$1"
  local got; got="$(sha256sum "$tmp" | cut -d' ' -f1)"
  if [ "$got" != "$2" ]; then rm -f "$tmp"; echo "checksum mismatch for $1: $got" >&2; exit 1; fi
  tar -xzf "$tmp" -C "$DEST"; rm -f "$tmp"
}

if [ ! -x "$DEST/nargo" ] || [ ! -x "$DEST/bb" ]; then
  mkdir -p "$DEST"
  get "https://github.com/noir-lang/noir/releases/download/v$NOIR_VERSION/noir-x86_64-unknown-linux-gnu.tar.gz" "$NOIR_SHA256_LINUX_X64" >&2
  get "https://github.com/AztecProtocol/aztec-packages/releases/download/v$BB_VERSION/barretenberg-amd64-linux.tar.gz" "$BB_SHA256_LINUX_X64" >&2
fi
[ "$("$DEST/nargo" --version | sed -n '1s/^nargo version = //p')" = "$NOIR_VERSION" ] || { echo "nargo is not $NOIR_VERSION" >&2; exit 1; }
[ "$("$DEST/bb" --version | sed -n 1p)" = "$BB_VERSION" ] || { echo "bb is not $BB_VERSION" >&2; exit 1; }
echo "$DEST"
