#!/usr/bin/env bash
# Proves one spend.
#
#   circuits/prove.sh <depth> <Prover.toml> <out dir>   -> <out dir>/proof, public_inputs
#
# The circuit must have been built at that depth (build.sh). The prover
# inputs come from `kenter-notes prove-inputs`.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="$("$HERE/toolchain.sh"):$PATH"
DEPTH="${1:?usage: prove.sh <depth> <Prover.toml> <out dir>}"
INPUTS="$(realpath "${2:?}")"
mkdir -p "${3:?}"; DEST="$(realpath "$3")"
B="$HERE/target/d$DEPTH"
[ -f "$B/target/kenter_note.json" ] || { echo "run build.sh $DEPTH first" >&2; exit 1; }
cd "$B"
cp "$INPUTS" Prover.toml
nargo execute >/dev/null
rm -rf out && mkdir out
bb prove -t evm -b target/kenter_note.json -w target/kenter_note.gz -k vk -o out >/dev/null 2>&1
bb verify -t evm -k vk -p out/proof -i out/public_inputs >/dev/null 2>&1 || { echo "the proof does not verify locally" >&2; exit 1; }
cp out/proof "$DEST/proof"; cp out/public_inputs "$DEST/public_inputs"
rm -f Prover.toml target/kenter_note.gz
