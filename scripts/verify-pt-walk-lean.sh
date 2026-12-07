#!/usr/bin/env bash
# Lean link for the pt_core page-table walker (scripts/pt_walk_lean.py).
#
# 1. Drift: crates/hal/src/pt_core.rs must still generate exactly
#    proofs/lean/RkProofs/RustPtWalkGen.lean (exec walker + Verus MMU spec).
# 2. Proof: RkProofs/RustPtWalk.lean (walk_to_l1 / leaf_entry_in == spec
#    tbl / view, for every table memory) compiles with no sorry and only
#    standard axioms. Core Lean only; no form-lang or lake build needed.
# 3. Mutants: each semantic mutation of the walker must fail the drift check
#    AND either break the Lean proof or be rejected by the extractor. A
#    control (unmutated) sandbox build must pass first.
# Runs in a few seconds.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
X="$ROOT/scripts/pt_walk_lean.py"
SRC="${PT_CORE_SRC:-$ROOT/crates/hal/src/pt_core.rs}"
LEAN_DIR="$ROOT/proofs/lean"
cd "$LEAN_DIR"  # pick up proofs/lean/lean-toolchain via elan

echo "[pt-walk-lean] drift check"
PT_CORE_SRC="$SRC" python3 "$X" --check

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/RkProofs"
cp "$LEAN_DIR/RkProofs/RustPtWalk.lean" "$tmp/RkProofs/"
build() {  # $1 = pt_core.rs; 0 = proofs hold, 1 = proof broken, 2 = extractor rejected
  PT_CORE_SRC="$1" PT_WALK_LEAN_OUT="$tmp/RkProofs/RustPtWalkGen.lean" python3 "$X" --write >"$tmp/last.log" 2>&1 || return 2
  local f
  for f in RustPtWalkGen RustPtWalk; do
    (cd "$tmp" && LEAN_PATH="$tmp" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
    if grep -q 'error' "$tmp/last.log"; then return 1; fi
  done
}

echo "[pt-walk-lean] proof + axioms"
build "$SRC" || { cat "$tmp/last.log"; echo "[pt-walk-lean] FAIL: proofs do not compile"; exit 1; }
ax=$(cd "$tmp" && printf 'import RkProofs.RustPtWalk\n%s\n' \
  "$(for t in p4_index_sidx p3_index_sidx p2_index_sidx p1_index_sidx leaf_live_live canonical_aligned_leaf_va \
       tbl3 walk_to_l1_spec leaf_entry_in_spec leaf_entry_four_cell_frame; do echo "#print axioms RkProofs.PtWalk.$t"; done)" \
  | LEAN_PATH="$tmp" lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[pt-walk-lean] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[pt-walk-lean] FAIL: non-standard axiom"; exit 1; fi
[ "$(grep -c 'depends on axioms\|does not depend on any axioms' <<<"$ax")" = 10 ] \
  || { echo "$ax"; echo "[pt-walk-lean] FAIL: missing theorem"; exit 1; }

echo "[pt-walk-lean] mutants (each must break the Lean link)"
W='/^fn walk_to_l1/,/^}/'
mutants=(
  's/    ((vaddr >> 30) \& 0x1FF) as usize/    ((vaddr >> 31) \& 0x1FF) as usize/|p3_index uses the wrong VA bits'
  "$W"'s/    let e = m.read(t1, p3_index(vaddr));/    let e = m.read(t1, p2_index(vaddr));/|walk indexes level 3 with the level-2 index'
  "$W"'s/    if !is_canonical_address(vaddr) || vaddr \& 4095 != 0 {/    if !is_canonical_address(vaddr) {/|walk accepts unaligned VAs'
  "$W"'s/    if !is_canonical_address(vaddr) || /    if /|walk accepts non-canonical VAs'
  "$W"'s/    let t2 = e \& ADDR;/    let t2 = e;/|walk follows an unmasked entry (flag bits into the table address)'
  '0,/e \& FLAG_HUGE != 0/s/    if e \& FLAG_PRESENT == 0 || e \& FLAG_HUGE != 0 {/    if e \& FLAG_PRESENT == 0 {/|walk descends through a 1 GiB-style huge PML4 entry'
  '/^pub const fn leaf_live/,/^}/s/FLAG_PRESENT | FLAG_PROT_NONE/FLAG_PRESENT/|leaf_live drops PROT_NONE leaves'
  '/^pub(crate) fn leaf_entry_in/,/^}/s/if leaf_live(e1) { Some(e1) } else { None }/Some(e1)/|leaf_entry_in returns dead leaves'
)
for e in "${mutants[@]}"; do
  m=${e%|*}; label=${e##*|}
  sed "$m" "$SRC" > "$tmp/pt_core.rs"
  if cmp -s "$tmp/pt_core.rs" "$SRC"; then echo "[pt-walk-lean] FAIL: mutant did not apply: $label"; exit 1; fi
  if PT_CORE_SRC="$tmp/pt_core.rs" python3 "$X" --check >/dev/null 2>&1; then
    echo "[pt-walk-lean] FAIL: drift check missed: $label"; exit 1; fi
  rc=0; build "$tmp/pt_core.rs" || rc=$?
  case $rc in
    0) echo "[pt-walk-lean] FAIL: Lean proofs survived mutant: $label"; exit 1;;
    2) echo "[pt-walk-lean] mutant rejected by extractor (ok): $label";;
    *) echo "[pt-walk-lean] mutant killed: $label"
       grep -m1 -o 'error[^:]*: .\{0,90\}' "$tmp/last.log" | sed 's/^/    /' || true;;
  esac
done
echo "[pt-walk-lean] PASS"
