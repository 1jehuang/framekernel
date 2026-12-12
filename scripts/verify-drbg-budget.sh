#!/usr/bin/env bash
# Independent production-step and history arguments, not a Rust-to-Lean refinement.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/verify-snapshot-randomness.py --selftest
scripts/verify-verus.sh --roots crates/kernel/verus/drbg_budget.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/DrbgBudget.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/ready.remaining - 1/ready.remaining - 2/' "$model" | lean --stdin 2>&1); then
    echo 'double-charge mutant survived' >&2
    exit 1
fi
grep -Eq 'unsolved goals|rewrite.*failed|tactic.*failed' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Lean rejected double-charged generation'
