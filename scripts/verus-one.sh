#!/usr/bin/env bash
# TEMP (not committed): verify only the given Verus roots, reusing verify-verus.sh's install.
set -uo pipefail
cd "$(dirname "$0")/.."
V=$(grep -m1 '^VERUS_VERSION=' scripts/verify-verus.sh | cut -d= -f2)
if [[ -w /srv/rk ]]; then C=/srv/rk/verus; else C=$HOME/.cache/rk-verus; fi
export RUSTUP_HOME=$C/rustup CARGO_HOME=$C/cargo
VERUS=$C/$V/verus-x86-linux/verus
[[ -x $VERUS ]] || { echo "no verus at $VERUS"; ls "$C"; exit 2; }
rc=0
for r in "$@"; do echo "== $r"; "$VERUS" --triggers-mode silent "$r" 2>&1 | tail -60 || rc=1; done
exit $rc
