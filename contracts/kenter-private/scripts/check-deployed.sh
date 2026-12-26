#!/usr/bin/env bash
#
# Checks that deployed private contracts verify proofs of this repository's
# circuit. A contract's address says nothing about the key its verifier
# holds, and nothing on the ledger checks it, so this reads both back.
#
#   scripts/check-deployed.sh [<contract id> ...]
#
# With no ids, checks every private contract listed for testnet in
# crates/kenter-client/src/network.rs. For each contract:
#
#   - its verifier takes only zero-knowledge proofs (flavour 1). The key does
#     not show this: both flavours of a circuit share one key;
#   - its verifier holds the key in contract/tests/fixtures/vk, the key of
#     circuits/kenter_note at the depth the fixtures were made at, and that
#     key is the one whose hash the wallet's build lists (PRIVATE_VK_SHA256);
#   - when the ids came from the build's list, its verifier is the one the
#     list names;
#   - its depth is that depth;
#   - its verifier's installed code is target/verifier.wasm, when that file
#     exists (scripts/build-verifier.sh builds it from the pinned source).
#     A build on another system can differ byte for byte; then compare the
#     printed hash with one from a build on the system that deployed.
#
# Reads only. Run from anywhere; needs the Stellar CLI and python3.
#
# Settings, from the environment:
#   KENTER_RPC         RPC endpoint (default: testnet)
#   KENTER_PASSPHRASE  network passphrase (default: testnet)
#   KENTER_SOURCE      any Stellar CLI identity; it signs nothing
#                      (default testnet-deployer)
#   KENTER_DEPTH       the depth the fixtures were made at (default 32)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

RPC_URL=${KENTER_RPC:-https://soroban-testnet.stellar.org:443}
PASSPHRASE=${KENTER_PASSPHRASE:-Test SDF Network ; September 2015}
NET=(--rpc-url "$RPC_URL" --network-passphrase "$PASSPHRASE")
SOURCE=${KENTER_SOURCE:-testnet-deployer}
DEPTH=${KENTER_DEPTH:-32}
PY=$(command -v python3 || command -v python)

LIST=../../crates/kenter-client/src/network.rs
listed_verifier=
if [ $# -eq 0 ]; then
  # shellcheck disable=SC2046
  set -- $(grep -oE 'contract: "C[A-Z2-7]{55}"' "$LIST" | cut -d'"' -f2)
  listed_verifier=$(grep -oE 'TESTNET_PRIVATE_VERIFIER: &str = "C[A-Z2-7]{55}"' "$LIST" | cut -d'"' -f2)
fi
[ $# -gt 0 ] || { echo "no contract ids given and none listed" >&2; exit 2; }

sha() { sha256sum "$1" | cut -d' ' -f1; }
want_key=$(sha contract/tests/fixtures/vk)
want_code=
[ -f target/verifier.wasm ] && want_code=$(sha target/verifier.wasm)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

bad=0
fail() { echo "FAIL  $*" >&2; bad=1; }

listed_key=$(grep -oE 'PRIVATE_VK_SHA256: &str = "[0-9a-f]{64}"' "$LIST" | cut -d'"' -f2)
if [ "$listed_key" = "$want_key" ]; then echo "ok    the build lists this circuit's key ($want_key)"
else fail "the build lists key ${listed_key:-none}, this circuit's is $want_key"; fi

for pool in "$@"; do
  echo "$pool"
  config=$(stellar contract invoke --id "$pool" --source "$SOURCE" "${NET[@]}" --send no -- config 2>/dev/null | tr -d '\r') \
    || { fail "cannot read its config"; continue; }
  verifier=$("$PY" -c "import sys,json; print(json.load(sys.stdin)['verifier'])" <<<"$config")
  depth=$("$PY" -c "import sys,json; print(json.load(sys.stdin)['depth'])" <<<"$config")
  if [ -n "$listed_verifier" ] && [ "$verifier" != "$listed_verifier" ]; then
    fail "its verifier is $verifier, the build lists $listed_verifier"
  fi
  if [ "$depth" = "$DEPTH" ]; then echo "  ok    depth $depth"
  else fail "depth is $depth, the circuit's is $DEPTH"; fi

  key=$(stellar contract invoke --id "$verifier" --source "$SOURCE" "${NET[@]}" --send no -- vk_bytes 2>/dev/null \
    | tr -d '\r"' | "$PY" -c "import sys,hashlib; print(hashlib.sha256(bytes.fromhex(sys.stdin.read().strip())).hexdigest())") \
    || { fail "cannot read the key of verifier $verifier"; continue; }
  if [ "$key" = "$want_key" ]; then echo "  ok    verifier $verifier holds this circuit's key"
  else fail "verifier $verifier holds key $key, this circuit's is $want_key"; fi

  flavour=$(stellar contract invoke --id "$verifier" --source "$SOURCE" "${NET[@]}" --send no -- flavour 2>/dev/null | tr -d '\r"') \
    || { fail "cannot read the flavour of verifier $verifier"; continue; }
  if [ "$flavour" = "1" ]; then echo "  ok    verifier $verifier takes only zero-knowledge proofs"
  else fail "verifier $verifier has flavour ${flavour:-unreadable}, not 1 (zero-knowledge)"; fi

  stellar contract fetch --id "$verifier" "${NET[@]}" --out-file "$work/v.wasm" >/dev/null 2>&1 \
    || { fail "cannot fetch the code of verifier $verifier"; continue; }
  code=$(sha "$work/v.wasm")
  if [ -z "$want_code" ]; then echo "  note  verifier code $code (no target/verifier.wasm to compare)"
  elif [ "$code" = "$want_code" ]; then echo "  ok    verifier code is target/verifier.wasm ($code)"
  else fail "verifier code is $code, target/verifier.wasm is $want_code"; fi
done
exit $bad
