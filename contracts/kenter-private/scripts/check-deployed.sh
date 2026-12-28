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
#   - the pool's own installed code is this repository's build, on the same
#     terms. An address says nothing about the code behind it either;
#   - how much life is left on all four entries that must stay alive: the
#     pool's instance and code, and the verifier's instance and code. A
#     pool whose code archives cannot be called at all, so this is the
#     reading that says whether a keeper is keeping up. The tree's leaves
#     and the spent list are *not* checked: they are read by ledger key,
#     which still returns an archived entry, so their rent is deliberately
#     not paid.
#
# Reads only. Run from anywhere; needs the Stellar CLI and python3.
#
# Settings, from the environment:
#   KENTER_RPC         RPC endpoint (default: testnet)
#   KENTER_PASSPHRASE  network passphrase (default: testnet)
#   KENTER_SOURCE      any Stellar CLI identity; it signs nothing
#                      (default testnet-deployer)
#   KENTER_DEPTH       the depth the fixtures were made at (default 32)
#   KENTER_MIN_DAYS    fail when an entry has less life than this (default
#                      30). Mainnet gives a new entry 120 days, so 30 is a
#                      quarter of the way to archival. Testnet gives 7, so
#                      a fresh deployment there is always under 30: pass
#                      KENTER_MIN_DAYS=3 when checking one.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

RPC_URL=${KENTER_RPC:-https://soroban-testnet.stellar.org:443}
PASSPHRASE=${KENTER_PASSPHRASE:-Test SDF Network ; September 2015}
NET=(--rpc-url "$RPC_URL" --network-passphrase "$PASSPHRASE")
SOURCE=${KENTER_SOURCE:-testnet-deployer}
DEPTH=${KENTER_DEPTH:-32}
MIN_DAYS=${KENTER_MIN_DAYS:-30}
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
POOL_WASM=target/wasm32v1-none/release/kenter_private.wasm
want_pool_code=
[ -f $POOL_WASM ] && want_pool_code=$(sha $POOL_WASM)

# The ledger the network is on now; everything below is measured against it.
rpc() {   # rpc METHOD PARAMS_JSON
  curl -s -m 60 -X POST -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC_URL"
}
NOW=$(rpc getLatestLedger '{}' | "$PY" -c "import sys,json; print(json.load(sys.stdin)['result']['sequence'])" 2>/dev/null)
[ -n "$NOW" ] || { echo "cannot read the network's current ledger from $RPC_URL" >&2; exit 2; }

# Ledgers of life left on one contract's instance. `contract read` prints the
# entry's last-modified and live-until ledgers as its last two fields, so the
# remaining life is the second of those less the ledger we are on.
instance_life() {
  local until
  until=$(stellar contract read --id "$1" "${NET[@]}" --output json 2>/dev/null \
    | tr -d '\r' | grep -oE '[0-9]{6,}' | tail -1)
  [ -n "$until" ] && echo $(( until - NOW ))
}

# Ledgers of life left on a code entry. `contract read` refuses a code key,
# so this asks the RPC directly with a ContractCode ledger key: discriminant
# 7, then the 32-byte wasm hash.
code_life() {
  local key until
  key=$("$PY" -c "import base64,struct,sys; print(base64.b64encode(struct.pack('>i',7)+bytes.fromhex(sys.argv[1])).decode())" "$1") || return 0
  until=$(rpc getLedgerEntries "{\"keys\":[\"$key\"]}" \
    | "$PY" -c "import sys,json; e=(json.load(sys.stdin)['result'].get('entries') or [{}])[0].get('liveUntilLedgerSeq'); print('' if e is None else e)" 2>/dev/null)
  [ -n "$until" ] && echo $(( until - NOW ))
}

# Report one entry's remaining life, and fail if it is nearly gone.
# 30 days is the threshold a keeper run should never let an entry reach.
life() {   # life WHAT LEDGERS
  if [ -z "$2" ]; then echo "  note  $1: life unreadable"; return; fi
  days=$(( $2 / 17280 ))
  if [ "$2" -le 0 ]; then fail "$1: archived"
  elif [ "$days" -lt "$MIN_DAYS" ]; then fail "$1: only $days days left ($2 ledgers); run the keeper"
  else echo "  ok    $1: $days days left"; fi
}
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

  stellar contract fetch --id "$verifier" "${NET[@]}" --out-file "$work/v.wasm" >/dev/null 2>&1 \
    || { fail "cannot fetch the code of verifier $verifier"; continue; }
  code=$(sha "$work/v.wasm")
  if [ -z "$want_code" ]; then echo "  note  verifier code $code (no target/verifier.wasm to compare)"
  elif [ "$code" = "$want_code" ]; then echo "  ok    verifier code is target/verifier.wasm ($code)"
  else fail "verifier code is $code, target/verifier.wasm is $want_code"; fi

  if stellar contract fetch --id "$pool" "${NET[@]}" --out-file "$work/p.wasm" >/dev/null 2>&1; then
    pool_code=$(sha "$work/p.wasm")
    if [ -z "$want_pool_code" ]; then echo "  note  pool code $pool_code (no $POOL_WASM to compare)"
    elif [ "$pool_code" = "$want_pool_code" ]; then echo "  ok    pool code is this build ($pool_code)"
    else fail "pool code is $pool_code, $POOL_WASM is $want_pool_code"; fi
  else
    fail "cannot fetch the pool's own code"
    pool_code=
  fi

  # The four entries that must outlive the pool's use. A wasm hash is the
  # sha256 of the installed code, which is what was just read back.
  life "pool instance" "$(instance_life "$pool")"
  [ -n "$pool_code" ] && life "pool code" "$(code_life "$pool_code")"
  life "verifier instance" "$(instance_life "$verifier")"
  life "verifier code" "$(code_life "$code")"

  key=$(stellar contract invoke --id "$verifier" --source "$SOURCE" "${NET[@]}" --send no -- vk_bytes 2>/dev/null \
    | tr -d '\r"' | "$PY" -c "import sys,hashlib; print(hashlib.sha256(bytes.fromhex(sys.stdin.read().strip())).hexdigest())") \
    || { fail "cannot read the key of verifier $verifier"; continue; }
  if [ "$key" = "$want_key" ]; then echo "  ok    verifier $verifier holds this circuit's key"
  else fail "verifier $verifier holds key $key, this circuit's is $want_key"; fi

  flavour=$(stellar contract invoke --id "$verifier" --source "$SOURCE" "${NET[@]}" --send no -- flavour 2>/dev/null | tr -d '\r"') \
    || { fail "cannot read the flavour of verifier $verifier"; continue; }
  if [ "$flavour" = "1" ]; then echo "  ok    verifier $verifier takes only zero-knowledge proofs"
  else fail "verifier $verifier has flavour ${flavour:-unreadable}, not 1 (zero-knowledge)"; fi
done
exit $bad
