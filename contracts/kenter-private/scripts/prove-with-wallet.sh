#!/usr/bin/env bash
# Proves with the desktop wallet, in the shape KENTER_PROVER expects:
#   <circuit json> <Prover.toml> <out dir>
# The circuit is not passed on: the wallet's prover carries its own, at
# depth 32. Set KENTER_BIN to the wallet program if `kenter` is not on PATH,
# and KENTER_PROVER_BIN to kenter-prover if it is not beside it.
set -euo pipefail
exec "${KENTER_BIN:-kenter}" prove-spend --inputs-file "$2" --out "$3" > /dev/null
