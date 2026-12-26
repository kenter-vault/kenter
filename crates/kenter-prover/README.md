# kenter-prover

Makes the zero-knowledge proof that spends a private-mode note
(`contracts/kenter-private`). The desktop wallet runs it as a separate
program: `kenter prove-spend`, and the `SpendProver` port in `kenter-wallet`.

**Testnet only**, like the contract: the proving system version it carries
is the one the testnet verifier pins (Barretenberg 6.1.0, Noir 1.0.0), and
that verifier release has had no external security review. Proofs are of
the zero-knowledge flavour.

## What is inside

| Piece | From | Pinned by |
|---|---|---|
| The circuit, at depth 32 | `circuits/compiled/kenter_note_d32.json` in this repository | SHA-256 |
| The prover: Barretenberg's WebAssembly build (threads) | Barretenberg's v6.1.0 release on GitHub | SHA-256 of the release archive and of the file |
| The reference string: 65,537 points and one more | Aztec's server | SHA-256, and a test (below) |
| Witness generation: Noir's `acvm`, `bn254_blackbox_solver`, `noirc_abi` | Noir's repository at v1.0.0 | commit |
| wasmtime 36, to run the prover | crates.io | `Cargo.lock` |

The pins are in `pins.txt`. `fetch.sh` downloads the pieces that are not in
this repository into `fetched/` and checks each. `build.rs` checks them
again, and compiles the prover's wasm, so the built program holds
everything and reads or downloads nothing when it runs.

Noir's crates are fetched, not declared as ordinary dependencies, because
they are not on crates.io at this version and cargo cannot check Noir's
repository out on Windows (some of its file paths are too long).

## Build and test

```
./fetch.sh                  # once; Git Bash on Windows, or Linux
cargo build --release --locked
cargo test --release --locked
```

For a release, `build-release.sh` empties `fetched/`, fetches everything
again and builds with `--locked`; the Windows installer build
(`packaging/windows/build-msi.ps1`) runs it and ships `kenter-prover.exe`
beside the wallet, inside the installer its checksum covers. `build.rs`
checks the downloaded files by hash, but of Noir's source it sees only the
commit that `fetch.sh` recorded, so edits made under `fetched/noir`
afterwards are not noticed; hence the fresh fetch.

The release archive's pinned SHA-256 (`BB_WASM_TGZ_SHA`) is the digest
GitHub publishes for that asset, which anyone can read from the release.

This crate is its own workspace, so the rest of the repository builds and
tests without `fetch.sh` having been run.

The tests prove the three spends in the contract's fixtures and check each
proof with Barretenberg's own verifier and the fixtures' key, and that the
public values are the scenario's. Zero-knowledge proofs are randomised, so
they cannot be compared byte for byte with the stored ones. The ledger's
verifier is checked against this prover by making the contract's fixtures
with it (`KENTER_PROVER="bash scripts/prove-with-wallet.sh"
scripts/make-fixtures.sh`) and running the contract's tests. They also check the reference string without trusting where
it came from: its second-group point must be the one written into the verifier's
source, and one pairing equation over a random combination of all 65,537
points shows they are the powers that go with it.

## Use

```
kenter-prover prove [--out <dir>] [--threads <n>]  < Prover.toml
```

The inputs hold the note's secrets and are read from standard input only.
The public values printed are the prover's own: compare them with the ones
that went in, as the desktop wallet does.
Exit codes: 0 proved; 2 wrong use; 10 the inputs do not fit the circuit;
11 the circuit does not hold for them (the note is not under that root, or
the key or signature is not the note's); 12 the prover failed.

One proof per run. Memory is capped at 1 GiB for the prover; a proof uses
about 150 MiB of it.

## Measured

Windows, 8 threads available: a whole run takes 5.3 seconds on 8 threads
and 17.4 on one, and peaks at about 215 MB. The program is 72 MB, most of
it the compiled prover.

## Changing the circuit or the toolchain

The circuit file is built on Linux by `circuits/build.sh 32` and copied
from `circuits/target/d32/target/kenter_note.json`. Its hash goes in
`pins.txt`, and the contract's fixtures are made again with
`contracts/kenter-private/scripts/make-fixtures.sh`. A new Noir or
Barretenberg version means new pins for all of the fetched pieces together:
the prover, the witness crates and the verifier must be of one version.
