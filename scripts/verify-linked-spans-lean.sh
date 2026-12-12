#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
lean -DwarningAsError=true RkProofs/LinkedSpans.lean
lean -DwarningAsError=true RkProofs/LinkedAliases.lean
for mutant in 'byte ≤ stop' 'byte + 1 < stop'; do
  if out=$(sed "s/byte < stop/$mutant/" RkProofs/LinkedSpans.lean | lean --stdin 2>&1); then
    echo "surviving mutant: $mutant" >&2; exit 1
  fi
  grep -q 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
  echo "Rejected upper boundary: $mutant"
done
