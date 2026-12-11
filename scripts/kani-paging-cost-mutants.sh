#!/usr/bin/env bash
# Mutant check for the paging cost-contract Kani harnesses
# (crates/hal/src/paging_cost_proofs.rs): each mutant adds avoidable
# page-table work to production code and must be KILLED.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-paging-cost-mutants.sh
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
T="$MUTANT_SCRATCH/.mut"; mkdir -p "$T"
FILES="crates/hal/src/paging.rs crates/hal/src/pt_core.rs crates/hal/src/mm.rs crates/hal/src/tlb_retire.rs"
for f in $FILES; do cp "$f" "$T/rkmut-$(basename $f)"; done
restore() { for f in $FILES; do cp "$T/rkmut-$(basename $f)" "$f"; done; }
kani() { cargo kani -p hal --lib --output-format terse -Z stubbing --harness "$1" >"$2" 2>&1; }
mut() { # name harness file python-expr
  restore
  python3 - "$3" "$4" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p = sys.argv[1]; s = open(p).read(); exec(sys.argv[2])
open(p, 'w').write(s)
PY
  local log="$T/rkmut-$1.log"
  if kani "$2" "$log"; then
    echo "$1 SURVIVED"; rc=1
  elif grep -Eq 'Failed Checks: assert(ion)? ' "$log" && ! grep -Eiq 'out of memory|CBMC failed|unwinding assertion' "$log"; then
    echo "$1 KILLED"; grep -m1 'Failed Checks:' "$log"
  else
    echo "$1 INCONCLUSIVE"; tail -20 "$log"; rc=1
  fi
}
H="cost_retire_stale_releases_at_most_one cost_dealloc_one_frame_per_call cost_zero_frame_counts_once cost_map_4k_soft_exact cost_leaf_entry_read_only cost_absent_span_read_only cost_occupied_mask_bounded cost_move_page_bounded"
rc=0
restore
for h in $H; do kani $h "$T/rkmut-base-$h.log" && echo "BASE $h OK" || { echo "BASE $h FAIL"; tail -5 "$T/rkmut-base-$h.log"; exit 1; }; done
mut M1 cost_absent_span_read_only crates/hal/src/paging.rs '
a = "let size = 1u64 << shift;"
assert s.count(a) == 1; s = s.replace(a, "let _ = m.read(table, idx);\n                " + a)'
mut M2 cost_occupied_mask_bounded crates/hal/src/paging.rs '
a = "if leaf_live(m.read(table, first + i))"
assert s.count(a) == 1
s = s.replace(a, "if leaf_entry_in(m, root, start + (i as u64) * 0x1000).is_some() || leaf_live(m.read(table, first + i))")'
mut M3 cost_move_page_bounded crates/hal/src/paging.rs '
a = "let leaf = m.read(st, p1_index(src));"
assert s.count(a) == 1; s = s.replace(a, "let _ = leaf_entry_in(m, root, dst);\n        " + a)'
mut M4 cost_leaf_entry_read_only crates/hal/src/pt_core.rs '
a = "pub(crate) fn leaf_entry_in<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<u64> {\n"
assert s.count(a) == 1; s = s.replace(a, a + "    let _ = walk_to_l1(m, root, vaddr);\n")'
mut M5 cost_move_page_bounded crates/hal/src/paging.rs '
a = "            m.write(p.src.0, p.src.1, 0);\n"
assert s.count(a) == 1; s = s.replace(a, a + a)'
mut M6 cost_map_4k_soft_exact crates/hal/src/pt_core.rs '
a = "        Ok(l) => l | soft,\n"
assert s.count(a) == 1; s = s.replace(a, "        Ok(l) => { let _ = walk_to_l1(m, root, vaddr); l | soft }\n")'
mut M7 cost_retire_stale_releases_at_most_one crates/hal/src/tlb_retire.rs '
a = "    ok && leaf_root == ack_root && leaf_seq < ack_seq\n}"
assert s.count(a) == 1; s = s.replace(a, "    ok && leaf_root == ack_root && leaf_seq <= ack_seq\n}")'
mut M8 cost_dealloc_one_frame_per_call crates/hal/src/mm.rs '
a = "self.allocated_frames -= 1;"
assert s.count(a) >= 1; s = s.replace(a, "self.allocated_frames = self.allocated_frames.saturating_sub(2);")'
mut M9 cost_zero_frame_counts_once crates/hal/src/mm.rs '
a = "crate::cost::add(crate::cost::Cost::PageZeroed, 1);"
assert s.count(a) == 1; s = s.replace(a, a + "\n    crate::cost::add(crate::cost::Cost::PageZeroed, 1);")'
exit $rc
