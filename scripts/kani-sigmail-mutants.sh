#!/usr/bin/env bash
# Kani gate for the cross-CPU signal mailbox tenant-isolation harness
# (kernel/src/sigmail.rs `prove_take_only_own_mail`, composed by
# FormLang/RustIsolation.lean). Base must pass; every mutant must be KILLED.
# usage: scripts/kani-sigmail-mutants.sh (justrust hosted; scratch copy)
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
F=crates/kernel/src/sigmail.rs
H=prove_take_only_own_mail
HU=prove_take_only_own_unparks
orig="$MUTANT_SCRATCH/orig.rs"; cp $F "$orig"
run() { scripts/kani-harness.sh kernel "$2" >"$1" 2>&1; }
rc=0
for h in "$H" "$HU"; do
  run "$MUTANT_SCRATCH/base.log" "$h" || { tail -20 "$MUTANT_SCRATCH/base.log"; exit 1; }
  echo "BASE $h OK"
done
mut() { # name old new
  cp "$orig" $F
  python3 - "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p='crates/kernel/src/sigmail.rs'; s=open(p).read(); a,b=sys.argv[1],sys.argv[2]
assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  local log="$MUTANT_SCRATCH/$1.log"
  if run "$log" "$4"; then echo "$1 SURVIVED"; rc=1
  elif grep -Fq "Failed Checks: assertion failed: $5" "$log"; then echo "$1 KILLED"
  else echo "$1 inconclusive"; tail -20 "$log"; rc=1; fi
}
mut take_all_unparks '            if p != pid {' '            if false {' "$HU" 'got.unpark.len() == 1'
mut take_other_sigs '        if let Some(bits) = self.sig.remove(&pid) {' '        if let Some(bits) = self.sig.pop_first().map(|(_, b)| b) {' "$H" 'm.take(2).sigs == 4'
mut post_misroutes '        let e = self.sig.entry(pid).or_insert_with(|| {' '        let e = self.sig.entry(pid ^ 1).or_insert_with(|| {' "$H" 'm.take(2).sigs == 4'
mut take_unfifo '            self.unpark.remove(i);' '            self.unpark.swap_remove(i);' "$HU" 'm.unpark[0] == (2, 21, 0)'
exit $rc
