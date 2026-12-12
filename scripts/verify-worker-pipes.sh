#!/usr/bin/env bash
# Pin both sides of the manual u64 -> Nat translation. This does not prove
# atomic ordering, FD lookup or propagation of serials through the caller.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
rust = Path('crates/kernel/src/linux_abi/tasks/live_snapshot/pipe_generation.rs').read_text()
lean = Path('proofs/lean/RkProofs/WorkerPipes.lean').read_text()
if rust.count('''ensures r == (!same_pipe && floor > 0 && floor <= input && floor <= output
        && input < u64::MAX && output < u64::MAX),''') != 1 or lean.count('''def limit : Nat := 2^64 - 1

def eligible (floor i o : Nat) (same : Bool) : Prop :=
  same = false ∧ floor > 0 ∧ floor ≤ i ∧ floor ≤ o ∧ i < limit ∧ o < limit''') != 1:
    raise SystemExit('Review the worker pipe Verus/Lean contract translation')
PY
bash scripts/verify-verus.sh --roots crates/kernel/verus/pipe_generation.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
lean -DwarningAsError=true RkProofs/WorkerPipes.lean
