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
# bb 0.87 reads the gzipped circuit, not nargo's JSON wrapper around it.
python3 -c "import json,base64,sys; open(sys.argv[2],'wb').write(base64.b64decode(json.load(open(sys.argv[1]))['bytecode']))" target/kenter_note.json target/kenter_note.acir.gz
rm -rf vk.d && mkdir vk.d
bb write_vk --scheme ultra_honk --oracle_hash keccak --bytecode_path target/kenter_note.acir.gz --output_path vk.d --output_format bytes_and_fields
cp vk.d/vk vk && rm -rf vk.d
echo "depth $DEPTH: $(bb gates --scheme ultra_honk -b target/kenter_note.acir.gz 2>/dev/null | grep -E 'circuit_size' | tr -d ' ,')  vk sha256 $(sha256sum vk | cut -d' ' -f1)"
