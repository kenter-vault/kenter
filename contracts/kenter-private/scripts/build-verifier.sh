#!/usr/bin/env bash
# Builds the proof verifier contract from its own repository at the pinned
# commit: NethermindEth/rs-soroban-ultrahonk, the revision the contract's
# tests run against. Writes target/verifier.wasm.
#
# The verifier is deployed once per circuit, with that circuit's key as its
# constructor argument. It is not Kenter code and is not modified.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
REPO=https://github.com/NethermindEth/rs-soroban-ultrahonk
REV=2d7e5f4acea785f819079baf551188fb0aff2e90
SRC=target/verifier-src
if [ ! -d "$SRC/.git" ]; then
  mkdir -p target
  git clone --quiet "$REPO" "$SRC"
fi
git -C "$SRC" fetch --quiet origin
git -C "$SRC" checkout --quiet --detach "$REV"
[ -z "$(git -C "$SRC" status --porcelain)" ] || { echo "verifier source has local changes" >&2; exit 1; }
(cd "$SRC" && stellar contract build --package rs-soroban-ultrahonk)
cp "$SRC/target/wasm32v1-none/release/rs_soroban_ultrahonk.wasm" target/verifier.wasm
echo "verifier $(git -C "$SRC" rev-parse HEAD)  wasm sha256 $(sha256sum target/verifier.wasm | cut -d' ' -f1)  $(wc -c < target/verifier.wasm) bytes"
