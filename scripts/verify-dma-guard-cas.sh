#!/usr/bin/env bash
# Check the Form locked instruction projection, not compiler lowering.
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$HOME/.elan/bin:$PATH"
lake build FormLang.Sys.Tso >/dev/null
model=RkProofs/DmaGuardCas.lean
audit=$({ cat "$model"; echo '#print axioms DmaGuardCas.sticky'; echo '#print axioms DmaGuardCas.protectedWord'; echo '#print axioms DmaGuardCas.userProtectedWord'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'DmaGuardCas.sticky' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for op in 'cmpxchg d a a u' 'cmpxchg d a e a'; do
    if out=$(sed "s/cmpxchg d a e u/$op/" "$model" | lake env lean --stdin 2>&1); then
        echo "survived: $op" >&2; exit 1
    fi
    grep -Fq 'Type mismatch: After simplification' <<<"$out" && grep -Fq 'tagged (r u)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form rejected DMA claim register substitution: $op"
done
grep -Fx "'DmaGuardCas.protectedWord' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'DmaGuardCas.userProtectedWord' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
for change in 's/x.testBit (2\*j) = false/x.testBit (2*j) = true/' 's/2\^64-1/2^63-1/g' 's/x.testBit (2\*j+1) = false/(x.testBit (2*j+1) = false ∨ j = 31)/'; do
    if out=$(sed "$change" "$model" | lake env lean --stdin 2>&1); then
        echo "survived: $change" >&2; exit 1
    fi
    grep -Fq 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form rejected packed claim error: $change"
done
