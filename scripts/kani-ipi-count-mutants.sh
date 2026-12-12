#!/usr/bin/env bash
# H10 exact IPI count under racy targets: run the Kani harnesses on the
# production `tlb_ack::{shootdown, shootdown_rounds}`, then mutants of that
# production code that must each be KILLED.
# usage: scripts/kani-ipi-count-mutants.sh   (local cargo-kani, ~1 min)
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
T="$MUTANT_SCRATCH/.mut-ipi"; mkdir -p "$T"
F=crates/hal/src/tlb_ack.rs
cp $F "$T/tlb_ack.rs"
restore() { cp "$T/tlb_ack.rs" $F; }
trap restore EXIT
rc=0
H1=tlb::ipi_count_proofs::prove_ipi_count_exact_per_send_scan_under_races
H2=tlb::ipi_count_proofs::prove_ipi_total_bounded_over_rounds_under_races
kani() { cargo kani -p hal --lib --output-format terse --harness "$1" >"$2" 2>&1; }
for h in $H1 $H2; do
  if kani $h "$T/base-${h##*::}.log"; then echo "BASE ${h##*::} OK"; else echo "BASE ${h##*::} FAIL"; tail -20 "$T/base-${h##*::}.log"; rc=1; fi
done
mut() { # name harness python
  restore
  python3 - "$F" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p=sys.argv[1]; s=open(p).read(); exec(sys.argv[2]); open(p,'w').write(s)
PY
  if kani "$2" "$T/mut-$1.log"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut M1-ipi-self $H1 'a="        if c != me && a.is_target(c) {\n            a.send_ipi(c);"
assert s.count(a)==1; s=s.replace(a,"        if a.is_target(c) {\n            a.send_ipi(c);",1)'
mut M2-ipi-twice $H1 'a="            a.send_ipi(c);\n"
assert s.count(a)==1; s=s.replace(a,"            a.send_ipi(c);\n            a.send_ipi(c);\n",1)'
mut M3-ipi-untargeted $H1 'a="        if c != me && a.is_target(c) {\n            a.send_ipi(c);"
assert s.count(a)==1; s=s.replace(a,"        if c != me {\n            let _ = a.is_target(c);\n            a.send_ipi(c);",1)'
mut M4-ipi-before-publish $H1 'a="    *generation = g;\n    a.publish(g);\n"
assert s.count(a)==1; s=s.replace(a,"    if me != 0 && a.is_target(0) { a.send_ipi(0); }\n    *generation = g;\n    a.publish(g);\n",1)'
mut M5-extra-round $H2 '"    while round < retries {"
a="    while round < retries {"
assert s.count(a)==1; s=s.replace(a,"    while round <= retries {",1)'
mut M6-reuse-generation $H2 'a="    *generation = g;\n    a.publish(g);\n"
assert s.count(a)==1; s=s.replace(a,"    a.publish(g);\n",1)'
restore
echo "[ipi-count] rc=$rc"
exit $rc
