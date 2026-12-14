#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/ScopeReview.lean
lean -DwarningAsError=true "$model"
for edit in \
    's/w.ids \.compilerArtifact == w.ids \.deviceCompletion/true/' \
    's/w.ids \.trustedControlPlane == w.ids \.deviceCompletion/true/' \
    's/w.ids \.residualChannels == w.ids \.deviceCompletion/true/' \
    's/complete (project w), false/complete (project w), consistent w/' \
    's/accepted r \.deviceCompletion/true/' \
    's/accepted r \.compilerArtifact/true/' \
    's/accepted r \.trustedControlPlane/true/' \
    's/accepted r \.residualChannels/true/' \
    's/r.vote row \.owner == \.accept/true/' \
    's/r.vote row \.security == \.accept/true/' \
    's/r.ownerId != r.securityId/true/' 's/⟨complete r, false⟩/⟨complete r, complete r⟩/'; do
    if out=$(sed "$edit" "$model" | lean --stdin 2>&1); then
        echo "survived: $edit" >&2
        exit 1
    fi
    grep -Eq 'error: (unsolved goals|Application type mismatch|Tactic `rfl` failed)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Rejected: $edit"
done
