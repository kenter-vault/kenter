#!/usr/bin/env bash
# Checks that the compiled circuit kept in this repository is what the
# source compiles to, and that the contract's test fixtures use its key.
#
#   circuits/check-compiled.sh [verifier key file ...]
#
# Builds the circuit at depth 32 with the pinned toolchain and compares:
#   - its bytecode and ABI with circuits/compiled/kenter_note_d32.json,
#     which is what crates/kenter-prover proves with;
#   - its verification key with circuits/compiled/kenter_note_d32.vk (the key
#     crates/kenter-prover carries), with
#     contracts/kenter-private/contract/tests/fixtures/vk, and with any further
#     key files named, such as one read back from a
#     deployed verifier.
# The rest of the compiled file (paths, debug data) depends on where it was
# built and is not compared. A deployed verifier is checked against the
# fixtures' key by `contracts/kenter-private/scripts/testnet.sh key 32`,
# which reads the key back from the ledger. Linux only. Run it whenever the circuit or the
# toolchain changes, and before a deployment that will hold value.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$HERE/build.sh" 32 >/dev/null
BUILT="$HERE/target/d32"
part() { # part <json> <name> : sha256 of one top-level value of the file
  python3 - "$1" "$2" <<'PY'
import hashlib, json, sys
value = json.load(open(sys.argv[1]))[sys.argv[2]]
print(hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest())
PY
}
fail=0
for name in bytecode abi; do
  a=$(part "$BUILT/target/kenter_note.json" "$name"); b=$(part "$HERE/compiled/kenter_note_d32.json" "$name")
  if [ "$a" = "$b" ]; then echo "ok    $name matches the source"; else echo "FAIL  $name differs from what the source compiles to"; fail=1; fi
done
for vk in "$HERE/compiled/kenter_note_d32.vk" "$HERE/../contracts/kenter-private/contract/tests/fixtures/vk" "$@"; do
  if cmp -s "$BUILT/vk" "$vk"; then echo "ok    key matches: $vk"; else echo "FAIL  key differs: $vk"; fail=1; fi
done
exit $fail
