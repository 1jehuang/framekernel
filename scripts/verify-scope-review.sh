#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/ScopeReview.lean
lean -DwarningAsError=true "$model"
for edit in 's/r.ownerId != r.securityId/true/' 's/⟨complete r, false⟩/⟨complete r, complete r⟩/'; do
    if out=$(sed "$edit" "$model" | lean --stdin 2>&1); then
        echo "survived: $edit" >&2
        exit 1
    fi
    grep -Eq 'error: (Application type mismatch|Tactic `rfl` failed)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Rejected: $edit"
done
