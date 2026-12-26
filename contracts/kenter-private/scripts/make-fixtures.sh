#!/usr/bin/env bash
# Regenerates the proofs the contract's tests replay
# (contract/tests/fixtures/). Run from contracts/kenter-private, on Linux,
# with nargo and bb on PATH (circuits/toolchain.sh).
#
# Set KENTER_PROVER to prove with another program, called as
# <command> <circuit json> <Prover.toml> <out dir>. The circuit must then
# already be built at this depth (circuits/build.sh), and Linux is not needed.
#
# One fixed scenario at tree depth 32, against a contract at a fixed address:
#
#   position 0  deposit   note A
#   position 1  deposit   a second note, never spent
#   position 2  pay       A -> B
#   position 3  pay       B -> C
#               redeem    C -> RECIPIENT, with a fee to FEE_TO
#
# Keys and blinds come from fixed seeds and signatures are deterministic, so
# the inputs and public values are the same on every run. The proofs are
# not: a zero-knowledge proof is randomised, so each run writes different
# proof bytes for the same statement.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
CIRCUITS=../../circuits
DEPTH=32
CONTRACT=CBFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWMPB
RECIPIENT=GBJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEFTE
FEE_TO=GBDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMGSF
FEE=1000
# The notes tool. Set KENTER_NOTES to a built binary to skip cargo.
notes() { ${KENTER_NOTES:-cargo run -q -p kenter-notes --} "$@" | tr -d '\r'; }

OUT=contract/tests/fixtures
W=target/fixtures
rm -rf "$W" && mkdir -p "$W" "$OUT"
if [ -z "${KENTER_PROVER:-}" ]; then "$CIRCUITS/build.sh" "$DEPTH"; fi
[ -f "$CIRCUITS/target/d$DEPTH/vk" ] || { echo "run circuits/build.sh $DEPTH first" >&2; exit 1; }
cp "$CIRCUITS/target/d$DEPTH/vk" "$OUT/vk"

for k in a b c d; do notes keygen "$W/$k.key" "fixture $k" > "$W/$k.owner"; done
for k in a b c d; do notes blind "fixture blind $k" > "$W/$k.blind"; done
commit() { notes commitment "$(cat "$W/$1.owner")" "$(cat "$W/$1.blind")"; }
CA=$(commit a); CD=$(commit d); CB=$(commit b); CC=$(commit c)

# spend <name> <key> <context> : proves against the leaves so far
spend() {
  notes prove-inputs "$W/$2.key" "$(cat "$W/$2.blind")" "$DEPTH" "$W/leaves" "$3" "$W/$1.toml" > "$W/$1.out"
  if [ -n "${KENTER_PROVER:-}" ]; then
    $KENTER_PROVER "$CIRCUITS/target/d$DEPTH/target/kenter_note.json" "$W/$1.toml" "$W/$1" 2>/dev/null
  else
    "$CIRCUITS/prove.sh" "$DEPTH" "$W/$1.toml" "$W/$1"
  fi
  cp "$W/$1/proof" "$OUT/$1.proof"
  # The inputs too: crates/kenter-prover's tests prove them again and check
  # that the proof verifies with the same public values. They hold the
  # fixture keys' secrets, which are not secret: they come from the fixed
  # seeds above.
  cp "$W/$1.toml" "$OUT/$1.toml"
  echo "$1_root = $(sed -n 's/^root //p' "$W/$1.out")"
  echo "$1_nullifier = $(sed -n 's/^nullifier //p' "$W/$1.out")"
}

{
  echo "# Written by scripts/make-fixtures.sh. Do not edit."
  echo "commit_a = $CA"; echo "commit_d = $CD"; echo "commit_b = $CB"; echo "commit_c = $CC"
  printf '%s\n%s\n' "$CA" "$CD" > "$W/leaves"
  spend pay1 a "$(notes context-pay "$CONTRACT" "$CB")"
  echo "$CB" >> "$W/leaves"
  spend pay2 b "$(notes context-pay "$CONTRACT" "$CC")"
  echo "$CC" >> "$W/leaves"
  spend redeem c "$(notes context-redeem "$CONTRACT" "$RECIPIENT" "$FEE" "$FEE_TO")"
  echo "final_root = $(notes root "$DEPTH" "$W/leaves")"
} > "$OUT/scenario.txt"
cat "$OUT/scenario.txt"
