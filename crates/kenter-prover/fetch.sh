#!/usr/bin/env bash
# Fetches what kenter-prover is built from and is not kept in this
# repository, into crates/kenter-prover/fetched/. Every piece is pinned
# below and checked; a piece that does not match is deleted and the script
# fails. Needs git, curl, tar, sha256sum, openssl and base64. Works in Git
# Bash on Windows.
#
#   noir/                          Noir's source at one commit, for the three
#                                  crates that work out a circuit's witness
#   barretenberg-threads.wasm.gz   the prover, from the @aztec/bb.js package
#   bn254_g1.dat, bn254_g2.dat     the reference string
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
OUT=fetched
mkdir -p "$OUT"
# The pins: also read by build.rs.
. ./pins.txt

sha() { sha256sum "$1" | cut -d' ' -f1; }
check() { # check <file> <sha256>
  [ "$(sha "$1")" = "$2" ] || { echo "$1 is not the pinned file; deleted" >&2; rm -f "$1"; exit 1; }
}

if [ "$(cat "$OUT/noir/.kenter-commit" 2>/dev/null)" != "$NOIR_COMMIT" ]; then
  rm -rf "$OUT/noir"
  # Some of the repository's test files have paths too long for Windows,
  # which is also why cargo cannot take it as a git dependency there.
  git -c core.longpaths=true clone -q --depth 1 --branch "$NOIR_TAG" https://github.com/noir-lang/noir "$OUT/noir"
  got=$(git -C "$OUT/noir" rev-parse HEAD)
  [ "$got" = "$NOIR_COMMIT" ] || { echo "noir $NOIR_TAG is at $got, not the pinned commit" >&2; rm -rf "$OUT/noir"; exit 1; }
  rm -rf "$OUT/noir/.git" "$OUT/noir/test_programs" "$OUT/noir/docs" "$OUT/noir/tooling/nargo_cli/tests"
  echo "$NOIR_COMMIT" > "$OUT/noir/.kenter-commit"
fi

if [ ! -f "$OUT/barretenberg-threads.wasm.gz" ]; then
  curl -fsSL -o "$OUT/bbjs.tgz" "https://registry.npmjs.org/@aztec/bb.js/-/bb.js-$BBJS.tgz"
  check "$OUT/bbjs.tgz" "$BBJS_TGZ_SHA"
  got="sha512-$(openssl dgst -sha512 -binary "$OUT/bbjs.tgz" | base64 | tr -d '\n')"
  [ "$got" = "$BBJS_NPM_INTEGRITY" ] || { echo "bb.js is not the package npm publishes as $BBJS; deleted" >&2; rm -f "$OUT/bbjs.tgz"; exit 1; }
  tar -xzf "$OUT/bbjs.tgz" -C "$OUT" --strip-components=4 package/dest/node/barretenberg_wasm/barretenberg-threads.wasm.gz
  rm -f "$OUT/bbjs.tgz"
fi
check "$OUT/barretenberg-threads.wasm.gz" "$WASM_SHA"

[ -f "$OUT/bn254_g1.dat" ] || curl -fsSL -r 0-$((G1_POINTS * 64 - 1)) -o "$OUT/bn254_g1.dat" https://crs.aztec.network/g1.dat
check "$OUT/bn254_g1.dat" "$G1_SHA"
[ -f "$OUT/bn254_g2.dat" ] || curl -fsSL -o "$OUT/bn254_g2.dat" https://crs.aztec.network/g2.dat
check "$OUT/bn254_g2.dat" "$G2_SHA"

echo "fetched and checked: $OUT"
