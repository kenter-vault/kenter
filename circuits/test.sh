#!/usr/bin/env bash
# Runs the circuit's tests with the pinned toolchain.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="$("$HERE/toolchain.sh"):$PATH"
cd "$HERE/kenter_note" && nargo test
