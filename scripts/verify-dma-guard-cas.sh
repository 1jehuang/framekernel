#!/usr/bin/env bash
# Check the Form locked instruction projection, not compiler lowering.
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$HOME/.elan/bin:$PATH"
lake build FormLang.Sys.Tso >/dev/null
model=RkProofs/DmaGuardCas.lean
audit=$({ cat "$model"; echo '#print axioms DmaGuardCas.sticky'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'DmaGuardCas.sticky' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for op in 'cmpxchg d a a u' 'cmpxchg d a e a'; do
    if out=$(sed "s/cmpxchg d a e u/$op/" "$model" | lake env lean --stdin 2>&1); then
        echo "survived: $op" >&2; exit 1
    fi
    grep -Fq 'Type mismatch: After simplification' <<<"$out" && grep -Fq 'tagged (r u)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form rejected DMA claim register substitution: $op"
done
