#!/usr/bin/env bash
# Mutant check for the IOMMU IO-1/2/3 Kani harnesses: each mutant must be KILLED.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-iommu-mutants.sh
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
F=crates/hal/src/iommu.rs
cp $F $MUTANT_SCRATCH/.rkmut-orig.rs
mut() { # name harness python-expr
  cp $MUTANT_SCRATCH/.rkmut-orig.rs $F
  python3 - "$3" <<'PY' || { echo "$1 APPLY-FAILED"; return; }
import sys
p='crates/hal/src/iommu.rs'; s=open(p).read(); exec(sys.argv[1])
open(p,'w').write(s)
PY
  if cargo kani -p hal --lib --output-format terse -Z stubbing --harness "$2" >$MUTANT_SCRATCH/.rkmut-$1.log 2>&1; then echo "$1 SURVIVED"; else echo "$1 KILLED"; grep -m4 -E "VERIFICATION:|Failed Checks|^error(\[|:)|Check [0-9]+:.*FAILURE" $MUTANT_SCRATCH/.rkmut-$1.log; fi
}
H1=prove_vtd_context_install_fail_closed H4=prove_revoke_releases_only_after_invalidation H6=prove_inv_sync_wait_ordering H7=prove_spacewalk_io_mem_contract
cp $MUTANT_SCRATCH/.rkmut-orig.rs $F
for h in $H1 $H4 $H6 $H7; do cargo kani -p hal --lib --output-format terse -Z stubbing --harness $h >$MUTANT_SCRATCH/.rkmut-base-$h.log 2>&1 && echo "BASE $h OK" || { echo "BASE $h FAIL"; tail -5 $MUTANT_SCRATCH/.rkmut-base-$h.log; }; done
mut M1 $H1 '
a="        self.mem.write(ctx, devfn as usize * 2 + 1, hi);\n        self.mem.write(ctx, devfn as usize * 2, lo);"
b="        self.mem.write(ctx, devfn as usize * 2, lo);\n        self.mem.write(ctx, devfn as usize * 2 + 1, hi);"
assert a in s; s=s.replace(a,b,1)'
mut M2 $H1 '
a="            || self.mem.read(ctx, devfn as usize * 2) & 1 != 0\n"
assert a in s; s=s.replace(a,"",1)'
mut M3 $H1 '
a="            ctx = self.alloc_table()?;\n            self.mem.write(root, bus as usize * 2 + 1, 0);\n            self.mem.write(root, bus as usize * 2, root_entry(ctx));"
b="            self.mem.write(root, bus as usize * 2, root_entry(0));\n            ctx = self.alloc_table()?;\n            self.mem.write(root, bus as usize * 2 + 1, 0);\n            self.mem.write(root, bus as usize * 2, root_entry(ctx));"
assert a in s; s=s.replace(a,b,1)'
mut M4 $H4 '
a="        if !self.clear(dom, frame) || !invalidate(self) {\n            return false;\n        }"
b="        if !self.clear(dom, frame) {\n            return false;\n        }\n        let _ = invalidate(self);"
assert a in s; s=s.replace(a,b,1)'
mut M5 $H4 '
a="        if !self.clear(dom, frame) || !invalidate(self) {\n            return false;\n        }\n        self.release(dom, frame)"
b="        if !self.clear(dom, frame) {\n            return false;\n        }\n        let r = self.release(dom, frame);\n        if !invalidate(self) {\n            return false;\n        }\n        r"
assert a in s; s=s.replace(a,b,1)'
mut M6 $H6 '
a="                InvEv::Polled(p)\n"
assert a in s; s=s.replace(a,"                InvEv::Polled(if p == InvPoll::Error { InvPoll::Pending } else { p })\n",1)'
mut M7 $H6 '
a="            InvStep::Arm => {\n                q.arm();\n                InvEv::Ok"
assert a in s; s=s.replace(a,"            InvStep::Arm => {\n                InvEv::Ok",1)
a="                q.ring();\n                InvEv::Ok"
assert a in s; s=s.replace(a,"                q.ring();\n                q.arm();\n                InvEv::Ok",1)'
mut M8 $H7 '
a="if t & (PAGE - 1) != 0 || t & !PTE_ADDR_MASK != 0 {"
assert a in s; s=s.replace(a,"if t & (PAGE - 1) != 0 {",1)'
mut M9 $H7 '
a="        match self.sp.alloc_table() {"
assert a in s; s=s.replace(a,"        match self.sp.mem.alloc_table().ok_or(DmaError::NoMemory) {",1)'
mut M10 $H7 '
a="                self.err = Some(e);"
assert a in s; s=s.replace(a,"                let _ = e;",1)'
mut M11 $H7 '
a="        if self.ledger.owner(t >> 12).is_some() {\n            return Err(DmaError::Conflict);\n        }\n"
assert a in s; s=s.replace(a,"",1)'
cp $MUTANT_SCRATCH/.rkmut-orig.rs $F
cp $MUTANT_SCRATCH/.rkmut-orig.rs $F
