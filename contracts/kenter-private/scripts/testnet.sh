#!/usr/bin/env bash
#
# The private mode on Stellar testnet: deploy it and run it end to end.
#
#   scripts/testnet.sh deploy   <depth>   deploy a verifier and a contract
#   scripts/testnet.sh scenario <depth>   deposit, pay, pay again, redeem,
#                                         and the calls that must be refused
#   scripts/testnet.sh window   <depth>   a proof made many inserts ago still works
#   scripts/testnet.sh key      <depth>   the deployed verifier holds this
#                                         repository's key (fixtures/vk)
#   scripts/testnet.sh race     <depth>   a spend prepared against the current
#                                         root, sent after an insert
#   scripts/testnet.sh full     <depth>   fill the tree (use depth 2), then
#                                         show deposit and pay refused and
#                                         redeem still paying
#
# Each depth is its own circuit, verifier and contract. `deploy` records the
# ids in target/testnet/d<depth>/ids and the other commands read them there.
# What each call was charged, and the resources its transaction declared,
# are appended to target/testnet/d<depth>/costs.
#
# Settings, from the environment:
#   KENTER_SOURCE        Stellar CLI identity that pays and deposits
#                        (default testnet-deployer). It is also the recipient
#                        of redemptions, so it needs a trustline to the asset.
#   KENTER_OTHER         a second funded identity (default kenter-owner-test)
#   KENTER_ASSET         asset, as CODE:ISSUER or `native` (default native)
#   KENTER_DENOMINATION  value of a note in the asset's smallest unit
#                        (default 10000, which is 0.001 of a 7-decimal asset)
#   KENTER_PROVER        a command to prove with in place of circuits/prove.sh,
#                        called as: <command> <circuit json> <Prover.toml> <out dir>
#   KENTER_WSL           on Windows, the WSL distribution that proves
#   KENTER_WSL_USER      and the user to run as there (default: WSL's own
#                        defaults). Unused on Linux.
#
# Testnet only: the network is fixed below, and the verifier release it
# deploys has had no external security review (README.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

RPC_URL=https://soroban-testnet.stellar.org:443
PASSPHRASE='Test SDF Network ; September 2015'
# Passed on every call. Inside this repository `--network testnet` fails,
# because the CLI reads the repository's .env (see scripts/deploy_testnet.sh).
NET=(--rpc-url "$RPC_URL" --network-passphrase "$PASSPHRASE")

SOURCE=${KENTER_SOURCE:-testnet-deployer}
ASSET=${KENTER_ASSET:-native}
DENOMINATION=${KENTER_DENOMINATION:-10000}
CIRCUITS=../../circuits

CMD=${1:-}
DEPTH=${2:-}
case "$DEPTH" in ''|*[!0-9]*) echo "usage: testnet.sh deploy|scenario|window|race|key|full <depth>" >&2; exit 2;; esac
RUN=target/testnet/d$DEPTH
mkdir -p "$RUN"

# Runs a script of this repository on Linux. Paths must be relative.
linux() {
  case "$(uname -s)" in
    Linux) bash "$@" ;;
    *) wsl ${KENTER_WSL:+-d "$KENTER_WSL"} ${KENTER_WSL_USER:+-u "$KENTER_WSL_USER"} -- bash "$@" ;;
  esac
}

notes() {
  if [ -n "${KENTER_NOTES:-}" ]; then "$KENTER_NOTES" "$@"; else cargo run -q -p kenter-notes -- "$@"; fi | tr -d '\r'
}

say() { printf '\n== %s\n' "$*"; }

# call <label> <function> [args...]   Sends a contract call, records its
# cost and prints its return value.
call() {
  local label=$1; shift
  local out
  out=$(stellar contract invoke --id "$POOL" --source "$SOURCE" "${NET[@]}" --cost -- "$@" 2> "$RUN/last.err") || {
    cat "$RUN/last.err" >&2; return 1; }
  local hash
  hash=$(sed -n 's/.*Signing transaction: \([0-9a-f]\{64\}\).*/\1/p' "$RUN/last.err" | tail -1)
  stellar tx fetch envelope --hash "$hash" "${NET[@]}" --output json 2>/dev/null > "$RUN/last.tx" || true
  python3 - "$label" "$RUN/last.err" "$RUN/last.tx" >> "$RUN/costs" <<'PY' || true
import json, re, sys
label, err, tx = sys.argv[1], open(sys.argv[2], encoding="utf-8", errors="replace").read(), sys.argv[3]
def find(o, k):
    if isinstance(o, dict):
        if k in o: return o[k]
        o = list(o.values())
    if isinstance(o, list):
        for v in o:
            r = find(v, k)
            if r is not None: return r
charged = re.findall(r"Fee Charged: (\d+)", err)
fee = "%.7f XLM" % (int(charged[-1]) / 1e7) if charged else "?"
try:
    r = find(json.load(open(tx, encoding="utf-8")), "resources")
    fp = r["footprint"]
    res = "instructions=%d entries_read=%d entries_written=%d write_bytes=%d" % (
        r["instructions"], len(fp["read_only"]) + len(fp["read_write"]), len(fp["read_write"]), r["write_bytes"])
except Exception:
    res = "(resources not read)"
print("%-8s fee_charged=%s %s" % (label, fee, res))
PY
  printf '%s\n' "$out" | tr -d '"\r'
}

# view <function> [args...]   Simulates a read call and prints the result.
view() {
  stellar contract invoke --id "$POOL" --source "$SOURCE" "${NET[@]}" --send no -- "$@" 2>/dev/null | tr -d '\r'
}

# refused <label> <error number> <function> [args...]   The call must fail
# with this contract error.
refused() {
  local label=$1 code=$2; shift 2
  if stellar contract invoke --id "$POOL" --source "$SOURCE" "${NET[@]}" -- "$@" > "$RUN/last.out" 2> "$RUN/last.err"; then
    echo "FAIL  $label: the call was accepted" >&2; exit 1
  fi
  if grep -q "Error(Contract, #$code)" "$RUN/last.err"; then
    echo "ok    $label: refused with error $code"
  else
    echo "FAIL  $label: refused, but not with error $code" >&2; tail -5 "$RUN/last.err" >&2; exit 1
  fi
}

# All leaves, one per line, into $RUN/leaves.
fetch_leaves() {
  : > "$RUN/leaves"
  local start=0 got
  while :; do
    got=$(view leaves --start "$start" --limit 64 | python3 -c "import json,sys; [print(x) for x in json.load(sys.stdin)]")
    [ -n "$got" ] || break
    printf '%s\n' "$got" >> "$RUN/leaves"
    start=$((start + $(printf '%s\n' "$got" | wc -l)))
  done
}

# prove <name> <key> <blind> <context>   Proves a spend of that note against
# the tree as it is now. Leaves <name>.proof, and ROOT and NULLIFIER set.
prove() {
  local name=$1 key=$2 blind=$3 context=$4
  fetch_leaves
  notes prove-inputs "$key" "$blind" "$DEPTH" "$RUN/leaves" "$context" "$RUN/$name.toml" > "$RUN/$name.out"
  ROOT=$(sed -n 's/^root //p' "$RUN/$name.out")
  NULLIFIER=$(sed -n 's/^nullifier //p' "$RUN/$name.out")
  # Before signing and proving: the tree built from the leaves that were
  # handed over must be one the contract knows.
  [ "$(view is_known_root --root "$ROOT")" = true ] || { echo "the leaves do not give a root the contract knows" >&2; exit 1; }
  local t0=$SECONDS
  if [ -n "${KENTER_PROVER:-}" ]; then
    $KENTER_PROVER "$CIRCUITS/target/d$DEPTH/target/kenter_note.json" "$RUN/$name.toml" "$RUN/$name"
  else
    linux "$CIRCUITS/prove.sh" "$DEPTH" "$RUN/$name.toml" "$RUN/$name"
  fi
  cp "$RUN/$name/proof" "$RUN/$name.proof"
  echo "      proved $name in $((SECONDS - t0)) s"
}

# newnote <name>   A fresh key and blind. Sets OWNER, BLIND, COMMIT.
newnote() {
  OWNER=$(notes keygen "$RUN/$1.key")
  BLIND=$(notes blind)
  echo "$BLIND" > "$RUN/$1.blind"
  COMMIT=$(notes commitment "$OWNER" "$BLIND")
}

load_ids() {
  [ -f "$RUN/ids" ] || { echo "no deployment at depth $DEPTH: run deploy first" >&2; exit 1; }
  # shellcheck disable=SC1090
  source "$RUN/ids"
  ME=$(stellar keys address "$SOURCE")
}

asset_id() { stellar contract id asset --asset "$ASSET" "${NET[@]}"; }

case "$CMD" in
deploy)
  say "circuit at depth $DEPTH"
  linux "$CIRCUITS/build.sh" "$DEPTH" | tail -1
  [ -f target/verifier.wasm ] || { echo "run scripts/build-verifier.sh first" >&2; exit 1; }
  WASM=target/wasm32v1-none/release/kenter_private.wasm
  [ -f "$WASM" ] || { echo "build the contract first: stellar contract build --package kenter-private" >&2; exit 1; }
  say "verifier"
  VERIFIER=$(stellar contract deploy --wasm target/verifier.wasm --source "$SOURCE" "${NET[@]}" \
    -- --vk_bytes-file-path "$CIRCUITS/target/d$DEPTH/vk" --flavour 1 | tr -d '\r')
  echo "$VERIFIER"
  say "contract ($ASSET, denomination $DENOMINATION, depth $DEPTH)"
  SAC=$(asset_id)
  POOL=$(stellar contract deploy --wasm "$WASM" --source "$SOURCE" "${NET[@]}" \
    -- --verifier "$VERIFIER" --asset "$SAC" --denomination "$DENOMINATION" --depth "$DEPTH" | tr -d '\r')
  echo "$POOL"
  {
    echo "VERIFIER=$VERIFIER"
    echo "POOL=$POOL"
    echo "ASSET_ID=$SAC"
    echo "DEPLOYED_DENOMINATION=$DENOMINATION"
    echo "VK_SHA256=$(sha256sum "$CIRCUITS/target/d$DEPTH/vk" | cut -d' ' -f1)"
  } > "$RUN/ids"
  : > "$RUN/costs"
  ;;

scenario)
  load_ids
  say "deposit note A, and a second note that stays"
  newnote a; CA=$COMMIT
  echo "      position $(call deposit deposit --from "$ME" --commitment "$CA")"
  newnote other
  echo "      position $(call deposit deposit --from "$ME" --commitment "$COMMIT")"
  refused "the same commitment again" 4 deposit --from "$ME" --commitment "$CA"
  refused "a commitment that is not a field value" 2 deposit --from "$ME" \
    --commitment ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

  say "pay A -> B"
  newnote b; CB=$COMMIT
  prove pay1 "$RUN/a.key" "$(cat "$RUN/a.blind")" "$(notes context-pay "$POOL" "$CB")"
  refused "the proof with another successor" 8 pay --root "$ROOT" --nullifier "$NULLIFIER" \
    --successor "$CA" --proof-file-path "$RUN/pay1.proof"
  echo "      position $(call pay pay --root "$ROOT" --nullifier "$NULLIFIER" --successor "$CB" --proof-file-path "$RUN/pay1.proof")"
  refused "the same proof again" 7 pay --root "$ROOT" --nullifier "$NULLIFIER" \
    --successor "$CB" --proof-file-path "$RUN/pay1.proof"

  say "pay B -> C"
  newnote c; CC=$COMMIT
  prove pay2 "$RUN/b.key" "$(cat "$RUN/b.blind")" "$(notes context-pay "$POOL" "$CC")"
  echo "      position $(call pay pay --root "$ROOT" --nullifier "$NULLIFIER" --successor "$CC" --proof-file-path "$RUN/pay2.proof")"

  say "redeem C"
  prove redeem "$RUN/c.key" "$(cat "$RUN/c.blind")" "$(notes context-redeem "$POOL" "$ME" 0 "$ME")"
  OTHER=$(stellar keys address "${KENTER_OTHER:-kenter-owner-test}")
  refused "the proof with another recipient" 8 redeem --root "$ROOT" --nullifier "$NULLIFIER" \
    --recipient "$OTHER" --fee 0 --fee_to "$ME" --proof-file-path "$RUN/redeem.proof"
  refused "the proof with another fee" 8 redeem --root "$ROOT" --nullifier "$NULLIFIER" \
    --recipient "$ME" --fee 1 --fee_to "$ME" --proof-file-path "$RUN/redeem.proof"
  # The nullifier plus the field modulus: the same value, different bytes.
  SHIFTED=$(python3 -c "print('%064x' % (int('$NULLIFIER', 16) + 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001))")
  refused "the nullifier written as itself plus the modulus" 2 redeem --root "$ROOT" --nullifier "$SHIFTED" \
    --recipient "$ME" --fee 0 --fee_to "$ME" --proof-file-path "$RUN/redeem.proof"
  call redeem redeem --root "$ROOT" --nullifier "$NULLIFIER" --recipient "$ME" --fee 0 --fee_to "$ME" \
    --proof-file-path "$RUN/redeem.proof" > /dev/null
  refused "the redeemed note again" 7 redeem --root "$ROOT" --nullifier "$NULLIFIER" \
    --recipient "$ME" --fee 0 --fee_to "$ME" --proof-file-path "$RUN/redeem.proof"

  say "redeem the note that stayed"
  prove redeem2 "$RUN/other.key" "$(cat "$RUN/other.blind")" "$(notes context-redeem "$POOL" "$ME" 0 "$ME")"
  call redeem redeem --root "$ROOT" --nullifier "$NULLIFIER" --recipient "$ME" --fee 0 --fee_to "$ME" \
    --proof-file-path "$RUN/redeem2.proof" > /dev/null
  echo "      leaves used: $(view leaf_count)"
  say "costs"; cat "$RUN/costs"
  ;;

window)
  load_ids
  say "deposit a note and prove its redemption now"
  newnote w
  call deposit deposit --from "$ME" --commitment "$COMMIT" > /dev/null
  prove early "$RUN/w.key" "$(cat "$RUN/w.blind")" "$(notes context-redeem "$POOL" "$ME" 0 "$ME")"
  EARLY_ROOT=$ROOT; EARLY_NULLIFIER=$NULLIFIER
  say "40 more inserts"
  for i in $(seq 1 40); do
    newnote "w$i"
    call deposit deposit --from "$ME" --commitment "$COMMIT" > /dev/null
    printf '.'
  done
  echo
  [ "$(view root)" != "\"$EARLY_ROOT\"" ] || { echo "FAIL  the root did not change" >&2; exit 1; }
  call redeem redeem --root "$EARLY_ROOT" --nullifier "$EARLY_NULLIFIER" --recipient "$ME" --fee 0 --fee_to "$ME" \
    --proof-file-path "$RUN/early.proof" > /dev/null
  echo "ok    the proof made 40 inserts ago still redeems"
  echo "      the other 40 notes stay in the tree: their keys are in $RUN"
  echo "      (a root running out after a day is tested in the contract's tests, not here)"
  ;;

key)
  # The deployed verifier must hold the key of the circuit kept in this
  # repository, and the contract must use that verifier. Reads the key back
  # from the ledger; nothing here is taken from the deployment's own record.
  load_ids
  want=$(sha256sum contract/tests/fixtures/vk | cut -d' ' -f1)
  got=$(stellar contract invoke --id "$VERIFIER" --source "$SOURCE" "${NET[@]}" --send no -- vk_bytes 2>/dev/null \
    | tr -d '\r"' | python3 -c "import sys,hashlib; print(hashlib.sha256(bytes.fromhex(sys.stdin.read().strip())).hexdigest())")
  if [ "$got" = "$want" ]; then echo "ok    the verifier $VERIFIER holds the fixtures' key"
  else echo "FAIL  the verifier's key is $got, the fixtures' is $want" >&2; exit 1; fi
  # Both flavours share one key, so the key alone does not show that proofs
  # must hide the witness.
  flavour=$(stellar contract invoke --id "$VERIFIER" --source "$SOURCE" "${NET[@]}" --send no -- flavour 2>/dev/null | tr -d '\r"')
  if [ "$flavour" = "1" ]; then echo "ok    the verifier takes only zero-knowledge proofs"
  else echo "FAIL  the verifier's flavour is ${flavour:-unreadable}, not 1 (zero-knowledge)" >&2; exit 1; fi
  if view config | grep -q "\"$VERIFIER\""; then echo "ok    the contract uses that verifier"
  else echo "FAIL  the contract does not name that verifier" >&2; exit 1; fi
  ;;

race)
  # A spend prepared against the current root must survive an insert that
  # lands before it is sent: the root is then no longer current, and the
  # transaction must already name the entry that remembers it.
  # The prepared spend is sent from a second account, so that the insert
  # in between does not use up its sequence number. A spend needs no
  # signature of its own, so any funded account can send it.
  load_ids
  SENDER=${KENTER_OTHER:-kenter-owner-test}
  say "deposit a note, prove its redemption, and prepare the transaction"
  newnote r
  call deposit deposit --from "$ME" --commitment "$COMMIT" > /dev/null
  prove race "$RUN/r.key" "$(cat "$RUN/r.blind")" "$(notes context-redeem "$POOL" "$ME" 0 "$ME")"
  stellar contract invoke --id "$POOL" --source "$SENDER" "${NET[@]}" --build-only -- \
    redeem --root "$ROOT" --nullifier "$NULLIFIER" --recipient "$ME" --fee 0 --fee_to "$ME" \
    --proof-file-path "$RUN/race.proof" 2>/dev/null \
    | stellar tx simulate --source "$SENDER" "${NET[@]}" 2>/dev/null > "$RUN/race.tx"
  [ -s "$RUN/race.tx" ] || { echo "FAIL  could not prepare the transaction" >&2; exit 1; }
  say "an insert lands first"
  newnote r2
  call deposit deposit --from "$ME" --commitment "$COMMIT" > /dev/null
  [ "$(view root | tr -d '\"')" != "$ROOT" ] || { echo "FAIL  the root did not change" >&2; exit 1; }
  say "send the prepared transaction"
  if stellar tx sign --sign-with-key "$SENDER" "${NET[@]}" < "$RUN/race.tx" 2>/dev/null \
      | stellar tx send "${NET[@]}" > "$RUN/race.out" 2> "$RUN/race.err" \
      && [ "$(view is_spent --nullifier "$NULLIFIER")" = true ]; then
    echo "ok    the prepared spend went through after the root changed"
  else
    echo "FAIL  the prepared spend failed" >&2; tail -5 "$RUN/race.err" >&2; exit 1
  fi
  ;;

full)
  load_ids
  SIZE=$((1 << DEPTH))
  [ "$SIZE" -le 16 ] || { echo "full: use a small depth (this would take $SIZE deposits)" >&2; exit 1; }
  say "fill the tree: $SIZE deposits"
  for i in $(seq 1 "$SIZE"); do
    newnote "f$i"
    echo "      position $(call deposit deposit --from "$ME" --commitment "$COMMIT")"
  done
  newnote extra
  refused "a deposit into a full tree" 5 deposit --from "$ME" --commitment "$COMMIT"
  say "pay from a full tree"
  prove fullpay "$RUN/f1.key" "$(cat "$RUN/f1.blind")" "$(notes context-pay "$POOL" "$COMMIT")"
  refused "a payment from a full tree" 5 pay --root "$ROOT" --nullifier "$NULLIFIER" \
    --successor "$COMMIT" --proof-file-path "$RUN/fullpay.proof"
  say "redeem every note from the full tree"
  for i in $(seq 1 "$SIZE"); do
    prove "fr$i" "$RUN/f$i.key" "$(cat "$RUN/f$i.blind")" "$(notes context-redeem "$POOL" "$ME" 0 "$ME")"
    call redeem redeem --root "$ROOT" --nullifier "$NULLIFIER" --recipient "$ME" --fee 0 --fee_to "$ME" \
      --proof-file-path "$RUN/fr$i.proof" > /dev/null
    echo "ok    redeemed note $i"
  done
  ;;

*)
  echo "usage: testnet.sh deploy|scenario|window|race|key|full <depth>" >&2; exit 2 ;;
esac
