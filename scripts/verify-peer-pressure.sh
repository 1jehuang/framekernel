#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/PeerPressure.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/previousEnd < s.used/previousEnd ≤ s.used/' "$model" | lean --stdin 2>&1); then
    echo 'repeated pressure watermark survived' >&2
    exit 1
fi
grep -q 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Peer pressure: rejected repeated watermark'
