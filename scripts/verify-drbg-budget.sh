#!/usr/bin/env bash
# Independent production-step and history arguments, not a Rust-to-Lean refinement.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/verify-snapshot-randomness.py --selftest
scripts/verify-verus.sh --roots crates/kernel/verus/{drbg_budget,drbg_seed}.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
check_model() {
    local model=$1 edit=$2 label=$3 out
    lean -DwarningAsError=true "$model"
    if out=$(sed "$edit" "$model" | lean --stdin 2>&1); then
        echo "$label mutant survived" >&2
        exit 1
    fi
    grep -Eq 'error: (omega could not prove|unsolved goals|[Tt]actic .*failed)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lean rejected $label"
}
check_model RkProofs/DrbgBudget.lean 's/ready.remaining - 1/ready.remaining - 2/' 'double-charged generation'
check_model RkProofs/DrbgBudget.lean 's/s.discarded + s.budget.remaining/s.discarded/' 'lost credit on reset'
check_model RkProofs/DrbgBudget.lean 's/0 < n ∧ n ≤ 256/0 < n ∧ n < 256/' 'denying recovery at exactly 256 bytes'
# The source guard pins the loop. Lean checks its byte-level model, not codegen.
check_model RkProofs/WipeBytes.lean 's/i = start + n then/i = start + n + 1 then/' 'shifted volatile store'
check_model RkProofs/SeedAssembly.lean 's/none :: _ => (1, none)/none :: _ => (0, none)/' 'failed entropy draw not counted'
check_model RkProofs/SeedAssembly.lean 's/seed.map (littleEndian w ++ ·)/seed.map (· ++ littleEndian w)/' 'reversed seed words'
