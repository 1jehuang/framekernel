#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/test-worker-recovery.py
cd proofs/lean
export PATH="$HOME/.elan/bin:$PATH"
model=RkProofs/RecoveryPlan.lean
out=$(lean -DwarningAsError=true "$model") || { echo "$out" >&2; exit 1; }
for theorem in exact once; do
  grep -Fx "'RecoveryPlan.$theorem' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$out"
done
# Check concrete decisions independently of the theorem proof scripts.
probe() {
  sed '/^theorem exact/,$d' "$model" | sed "$1"
  cat <<'LEAN'
def row : Row := ⟨0, "a", "alice", "c1", 1073741824, "digest"⟩
example : accepts [row] [row] := by simp [accepts]
example : ¬ accepts [row] [] := by simp [accepts]
example : ¬ accepts [] [row] := by simp [accepts]
end RecoveryPlan
LEAN
}
probe '' | lean -DwarningAsError=true --stdin
for change in 's/pending = \[\]/True/' 's/r ∈ pending ∧/True ∧/' 's/pending.erase r/pending/'; do
  if out=$(probe "$change" | lean --stdin 2>&1); then
    echo "FAIL: survived $change" >&2; exit 1
  fi
  grep -q '⊢ False' <<<"$out" || { echo "$out" >&2; exit 1; }
  echo "Recovery plan rejected $change"
done
