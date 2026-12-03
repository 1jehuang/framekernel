#!/usr/bin/env bash
# x86-TSO litmus tests (herd7, herdtools7 x86tso.cat) mirroring the production
# TLB-shootdown ordering in crates/hal/src/tlb.rs. Each test's observation
# must match scripts/litmus/expect.txt (Never = forbidden outcome unreachable;
# *_mut = mutated ordering, must be Sometimes so the test is not vacuous).
# Install: opam switch create herd ocaml-system && opam install herdtools7
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/scripts/litmus"
if ! command -v herd7 >/dev/null 2>&1; then
  if command -v opam >/dev/null 2>&1 && opam switch list 2>/dev/null | grep -q herd; then
    eval "$(opam env --switch=herd)"
  fi
fi
command -v herd7 >/dev/null 2>&1 || { echo "FAIL: herd7 not installed (see header)" >&2; exit 1; }
FAIL=0
while read -r name want; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  got=$(herd7 -model x86tso.cat "$name.litmus" | awk '/^Observation/ {print $3}')
  if [[ "$got" == "$want" ]]; then
    echo "  OK   $name: $got"
  else
    echo "  FAIL $name: expected $want, herd7 says ${got:-<error>}" >&2
    FAIL=1
  fi
done < expect.txt
for f in *.litmus; do
  grep -q "^$(basename "$f" .litmus) " expect.txt || { echo "  FAIL $f has no expectation" >&2; FAIL=1; }
done
exit "$FAIL"
