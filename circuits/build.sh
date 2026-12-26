#!/usr/bin/env bash
# Builds the note circuit at one tree depth and writes its verification key.
#
#   circuits/build.sh <depth>       -> circuits/target/d<depth>/vk
#
# The tree depth is fixed inside the circuit, so each depth is a different
# circuit with a different key. The source keeps depth 32; this script copies
# it with the one constant changed. Linux only; installs the pinned nargo and
# bb on first use (toolchain.sh).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="$("$HERE/toolchain.sh"):$PATH"
DEPTH="${1:?usage: build.sh <depth>}"
case "$DEPTH" in ''|*[!0-9]*) echo "depth must be a number" >&2; exit 1;; esac
[ "$DEPTH" -ge 1 ] && [ "$DEPTH" -le 32 ] || { echo "depth must be 1 to 32" >&2; exit 1; }
OUT="$HERE/target/d$DEPTH"
mkdir -p "$OUT/src"
sed -E "s/^global DEPTH: u32 = [0-9]+;/global DEPTH: u32 = $DEPTH;/" "$HERE/kenter_note/src/main.nr" > "$OUT/src/main.nr"
grep -q "^global DEPTH: u32 = $DEPTH;" "$OUT/src/main.nr" || { echo "could not set the depth" >&2; exit 1; }
printf '[package]\nname = "kenter_note"\ntype = "bin"\nauthors = [""]\n\n[dependencies]\nposeidon = { path = "../../vendor/poseidon" }\n' > "$OUT/Nargo.toml"
cd "$OUT"
nargo compile
# One key for both proof flavours; the proofs use the zero-knowledge one.
rm -rf vk.d
bb write_vk -t evm -b target/kenter_note.json -o vk.d >/dev/null
cp vk.d/vk vk && rm -rf vk.d
echo "depth $DEPTH: $(bb gates -b target/kenter_note.json 2>/dev/null | grep -E 'circuit_size' | tr -d ' ,')  vk sha256 $(sha256sum vk | cut -d' ' -f1)"
