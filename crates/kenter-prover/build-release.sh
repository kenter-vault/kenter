#!/usr/bin/env bash
# Builds kenter-prover for a release: everything fetched again into an
# empty fetched/, then built with the lock file as committed. The build
# checks Noir's source only by the commit fetch.sh records, so a release
# never builds from a fetched/ that has been lying around.
#
#   crates/kenter-prover/build-release.sh
#
# Output: crates/kenter-prover/target/release/kenter-prover(.exe)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
rm -rf fetched
./fetch.sh
CARGO_HTTP_MULTIPLEXING=false cargo build --release --locked
