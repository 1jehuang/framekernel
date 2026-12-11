#!/usr/bin/env bash
# Kani gate for production core scheduling: mutate the gate step fns in
# hal/src/coresched.rs and replay `percpu::prove_production_sched_no_smt_corun_and_switch_fenced`
# (two SMT siblings through production ring3_enter/ring3_exit: no cross-tenant
# co-run, the switch is IBPB/VERW fenced per policy).
# Base must pass; every mutant must fail an assertion on the hosted Kani runner.
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
F=crates/hal/src/coresched.rs
H=prove_production_sched_no_smt_corun_and_switch_fenced
orig="$MUTANT_SCRATCH/orig.rs"; cp $F "$orig"
# The inductive step also checks the Claim -> Fence transition itself. The
# production gate executes enter_tenant unconditionally after the claim loop.
run() { bash scripts/kani-harness.sh hal "$H" prove_coresched_inv_step >"$1" 2>&1; }
rc=0
run $MUTANT_SCRATCH/rk-coresched-base.log && echo "BASE $H OK" || { echo "BASE $H FAIL"; tail -20 $MUTANT_SCRATCH/rk-coresched-base.log; exit 1; }
mut() { # name old new
  cp "$orig" $F
  python3 - "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p='crates/hal/src/coresched.rs'; s=open(p).read(); a,b=sys.argv[1],sys.argv[2]
assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  local log="$MUTANT_SCRATCH/rk-coresched-$1.log"
  if run "$log"; then
    echo "$1 SURVIVED"; rc=1
  elif grep -q 'Failed Checks:' "$log" && ! grep -Eiq 'out of memory|CBMC failed|unwinding assertion' "$log"; then
    echo "$1 KILLED"; grep -m1 'Failed Checks:' "$log"
  else
    echo "$1 INCONCLUSIVE"; tail -20 "$log"; rc=1
  fi
}
mut claim_any_tenant '    } else if word / HOLDERS == tenant && n < HOLDERS - 1 {' '    } else if n < HOLDERS - 1 {'
mut release_drops_all '    if word % HOLDERS <= 1 { 0 } else { word - 1 }' '    0'
mut claim_skips_fence '                    ph: Ph::Fence,
                },
                Some(w2),' '                    ph: Ph::Ready,
                },
                Some(w2),'
exit $rc
