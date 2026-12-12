#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/EnaReset.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/poll true n start && poll false n finish/poll true n start || poll false n finish/' "$model" | lean --stdin 2>&1); then
    echo 'one-phase acknowledgement survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Lean rejected one-phase reset acknowledgement'
