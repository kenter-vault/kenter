# Kenter private mode

**Testnet only.** A second escrow contract, separate from the mint, where a
note is a hidden entry in a Merkle tree and is spent with a zero-knowledge
proof. The mint and roster are not involved and are not changed.

It must not hold real value as it stands. Proofs use the zero-knowledge
flavour of the UltraHonk verifier (`ultrahonk_soroban_verifier`
0.2.0-beta.1, with Noir 1.0.0 and bb 6.1.0), which hides what a proof was
made from. That release, its port to bb 6.1 and its zero-knowledge
verification have had no external security review.

## What is here

| Path | What |
|---|---|
| `contract/` | The contract: `deposit`, `pay`, `redeem`, the tree, the life of a root. |
| `contract/src/note.rs` | Every hash of the mode outside the circuit. |
| `notes/` | `kenter-notes`, a command-line stand-in for the wallet: keys, commitments, tree paths, signatures, prover inputs. |
| `scripts/` | Build the verifier, regenerate test proofs, deploy and run on testnet, check a deployment against this circuit (`check-deployed.sh`). |
| `../../circuits/kenter_note/` | The Noir circuit. |
| `../../circuits/*.sh` | Install the pinned toolchain, build the circuit at a tree depth, prove. |

## How a note works

A note belongs to a secp256k1 key and a nullifier secret `nk`.

```
owner      = H(11, public key as four 16-byte halves, nk)    handed to a payer
commitment = H(12, owner, blind)                             the leaf in the tree
nullifier  = H(13, nk, commitment)                           published when spent
message    = H(14, nullifier, context)                       what the key signs
```

`H` is Poseidon2 over the BN254 scalar field. The circuit proves that some
leaf under `root` is a commitment the spender can open, that `nullifier`
belongs to it, and that the note's key signed `message`. Its public values
are `root`, `nullifier` and `context`.

`context` is what the spend does. The contract computes it from the call's
own arguments, so a proof made for one action verifies for no other:

```
pay:     H(22, contract, successor commitment)
redeem:  H(21, contract, recipient, fee, fee recipient)
```

An address is three values: its kind (0 account, 1 contract) and the two
16-byte halves of its 32 bytes. The contract's own address is always a
contract, so its kind is left out.

## The contract

One instance holds one asset at one denomination, so every note in a tree
has the same value. Everything is fixed by the constructor. There is no
admin and no upgrade.

| Call | Does | Signed by |
|---|---|---|
| `deposit(from, commitment)` | Takes one denomination from `from`, inserts the commitment, returns its position. | `from` |
| `pay(root, nullifier, successor, proof)` | Spends a note and inserts the successor commitment. Returns its position. | Nobody. The proof is the authority. |
| `redeem(root, nullifier, recipient, fee, fee_to, proof)` | Spends a note. Pays `fee` to `fee_to` and the rest to `recipient`. | Nobody |
| `root`, `is_known_root`, `leaf_count`, `leaves(start, limit)`, `spent_count`, `spent_digest`, `nullifiers(start, limit)`, `is_spent`, `config` | Reads. | |

Rules it enforces:

- It computes the tree and every root itself. Nobody posts a root.
- A proof may be against the current root or any root replaced within about
  the last day (17,280 ledgers), however many inserts have landed since.
  The window is in time because a count of roots can be pushed past by
  anyone who lands that many inserts. A wallet should still prove against
  the newest root it can: a proof against an old root shows the note is
  among the leaves that existed then.
- A root, nullifier or commitment that is not below the field modulus is
  refused. The same value written as itself plus the modulus would otherwise
  be a second nullifier for one note.
- A commitment already in the tree is refused, and so is zero.
- When every position is used, `deposit` and `pay` are refused. `redeem`
  inserts nothing and keeps working.
- A proof whose first 256 bytes (its pairing-point object) are not zero is
  refused before the verifier is called. The circuit does not verify other
  proofs, so an honest proof always leaves them zero.
- Nothing is keyed on the proof's bytes.
- `redeem` refuses to pay this contract or the asset's own contract, where
  the value would be lost.
- Every nullifier it accepts is also added to a list, in the order spent,
  so a wallet can download all of them and find its own spent notes
  without naming one. Beside the list's length it keeps a running SHA-256
  over it (32 zero bytes, then `sha256(previous ‖ nullifier)` per spend), so
  a wallet can check the list it downloaded as it checks leaves against the
  root. `is_spent` asks about one nullifier by name; a wallet
  should not use it, since asking shows the endpoint which nullifier it
  cares about.

### Rent

The contract extends nothing's life.

- **Leaves, commitments, nullifiers and the list of nullifiers** are
  persistent entries written with the network's minimum life (120 days on
  mainnet). After that they are archived, not deleted. A spent nullifier
  cannot come back as unspent. An archived leaf or list entry can still be
  read from the ledger by its key, at no cost, which is how a wallet should
  fetch them. The `leaves` and `nullifiers` calls read only live ones.
- **A replaced root** is a temporary entry that the network drops by itself
  after a day.
- **The contract's instance and code, and the verifier's,** must be kept
  alive from outside, by a keeper or by anyone who values the contract.
  Anyone can extend or restore them. Using the contract does not extend
  them: however busy it is, they are archived when their life runs out and
  the next caller pays to restore them. The code entries are the expensive
  part. One code entry serves every instance built from it. The contract
  does not extend them itself, because that would put the whole bill on
  whichever user happened to call next.

What it cannot enforce, and a deployer or wallet must:

- **Depth.** The constructor cannot check that `depth` is the depth the
  verifier's circuit was built at. A wrong depth takes deposits that can
  never be spent. Spend one note end to end before giving out an address.
- **The asset.** It must move exactly the amount asked: no fee on transfer,
  no rebasing. A Stellar asset contract qualifies.
- **Rent on itself and on the verifier.** See above. If either is archived,
  calls fail until someone restores it.
- **One commitment, one instance.** A commitment does not name the contract
  it is in, so the same owner value and blind give the same commitment and
  nullifier in every instance. A proof still works in one instance only.
  A wallet must never reuse an owner value and blind across instances. The
  Kenter wallet derives each blind from the contract's address, so a note
  it makes is a different commitment in every instance.

`pay` has no fee. A note is worth exactly one denomination and so is its
successor, so there is nothing to take a fee from. Paying a relayer for
submitting a `pay` is not designed yet.

## How a payment works

The recipient makes the note. Its key, nullifier secret and blind all come
from the recipient's seed, the contract and an index, and the recipient
gives the payer only the finished commitment, as a request:

    kenter-private-request:1:<contract>:<commitment in hex>

The payer proves a spend of one of its notes bound to that commitment, and
the contract inserts it. The recipient's wallet finds the commitment among
the new leaves; the payer sends nothing back and holds nothing the
recipient needs. Every note a wallet was paid can therefore be found again
from its seed.

A request holds no secret. Whoever sees it can tell which leaf it becomes,
and can pay it. If someone else deposits to it first, the recipient has the
note at their cost and the payer's payment is refused (the commitment is
already in the tree), with the payer's note unspent.

## What a wallet trusts its endpoint for

A wallet downloads every leaf and checks that they give the root the
contract reports. That shows the leaves and the root agree with each other.
Both come from the RPC endpoint, so it does not show they are on the chain.

It also downloads the whole list of nullifiers and checks it against the
running digest the contract reports in the same reading. Like the root,
that shows the list and the digest agree; both come from the endpoint.
A copy that fails a check is fetched again from the start, so one spoilt
by an earlier lying endpoint does not stay wrong.

An endpoint that lies cannot take a note or make the contract accept a
wrong proof. It can show a wallet a payment that was never made, and it can
call a live note spent or a spent one live, if it lies about the list and
the digest together. A note wrongly shown spent comes back at the next
sync against an honest endpoint; a spend of a note
wrongly shown live is refused by the contract. Someone who hands over
goods against a private payment should read it from an endpoint they
trust, or from two.

## Build and test

The contract needs Rust 1.92 or later (`rust-toolchain.toml` here pins it).
The circuit tools run on Linux only. On Windows, run the `circuits/` scripts
under WSL.

```
cargo test                                         # contract and vectors
stellar contract build --package kenter-private    # the wasm
bash ../../circuits/test.sh                        # circuit tests (Linux)
```

The contract's tests replay real proofs kept in `contract/tests/fixtures/`.
`scripts/make-fixtures.sh` regenerates them and must be rerun whenever the
circuit, a hash or a context format changes.

The same sample values are pinned on both sides: in the circuit's tests and
in `contract/tests/vectors.rs`. If one side's hash changes, a test fails.

## Run on testnet

```
scripts/build-verifier.sh             # the verifier's wasm, from its own repository
scripts/testnet.sh deploy 32          # circuit, verifier and contract at depth 32
scripts/testnet.sh scenario 32        # deposit, pay, pay again, redeem, and the refusals
scripts/testnet.sh window 32          # a proof made 40 inserts ago still works
scripts/testnet.sh race 32            # a spend prepared before an insert, sent after it
scripts/testnet.sh deploy 2 && scripts/testnet.sh full 2    # a full tree
```

See the top of `scripts/testnet.sh` for its settings.

## Measured on testnet

Protocol 30, one USDC note of 0.001. "Instructions" is what the
transaction declared, against a limit of 400 million.

| Call | Instructions, depth 32 | Fee charged, testnet | Instructions, depth 20 |
|---|---|---|---|
| `deposit` | 73.3 million | 0.010 XLM | 46.2 million |
| `pay` | 163.2 million | 0.018 XLM | 136.1 million |
| `redeem` | 93.3 million | 0.010 XLM | 93.2 million |

The tree is built at depth 32. The depth-20 column is for comparison.
Much of each fee is rent for the new entries' first life, which is 7 days
on testnet and 120 days on mainnet, so mainnet fees will be several times
these. With entries written at the longest life instead (180 days), the
same calls cost 0.152, 0.230 and 0.079 XLM on testnet.

Restoring an archived entry of about the size of a leaf cost 0.0027 XLM on
testnet, for 7 days of new life, and two in one transaction cost 0.0053.
An archived entry was returned by the RPC's `getLedgerEntries` with its
contents, without restoring it.

Extending the contract's code entry (26 KB) from 7 to 180 days of life
cost 106.8 XLM on testnet. That is the reason the contract does not extend
its own life.

The circuit is 42,740 gates at depth 32 and 41,756 at depth 20. A proof
takes 5 to 10 seconds with the Linux `bb` under WSL with 2 GB of memory.

`scripts/testnet.sh` and `scripts/make-fixtures.sh` take another prover in
`KENTER_PROVER`, called as `<command> <circuit json> <Prover.toml> <out dir>`.
`scripts/prove-with-wallet.sh` is one: it proves with the desktop wallet
(`kenter prove-spend`, which runs `crates/kenter-prover`) on Windows,
without Linux. The depth-32 run above was repeated with it and the test
fixtures are that prover's: 2.5 seconds a proof on 8 threads, 5.8 on one.
The two provers give the same bytes for the same inputs.
