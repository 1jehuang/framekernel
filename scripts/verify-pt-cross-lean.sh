#!/usr/bin/env bash
# Lean link for pt_core map/unmap cross-root non-interference and the side-door
# capability check (scripts/pt_lean.py, RkProofs/RustPtCross.lean,
# RkProofs/RustCheckSpec.lean).
#
# 1. Drift: pt_core.rs must still generate exactly RkProofs/RustPtGen.lean.
# 2. Proof: RustPtCross (generated map/unmap refine RustAddrSpace.Step on other
#    tenants, lemma_cross_root) and RustCheckSpec compile, no sorry, standard axioms.
# 3. Mutants: each semantic mutation of pt_core.rs / sidedoor.rs must fail the
#    drift check AND break the Lean proofs (or be rejected by the extractor).
#    An unmutated sandbox control build must pass first.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
X="$ROOT/scripts/pt_lean.py"
SX="$ROOT/scripts/sidedoor-lean-extract.py"
SRC="$ROOT/crates/hal/src/pt_core.rs"
SD="$ROOT/crates/kernel/src/sidedoor.rs"
LEAN_DIR="$ROOT/proofs/lean"
cd "$LEAN_DIR"

echo "[pt-cross-lean] drift check"
python3 "$X" --check
echo "[pt-cross-lean] lake build RkProofs.RustPtCross RkProofs.RustCheckSpec"
lake build RkProofs.RustPtCross RkProofs.RustCheckSpec >/dev/null
ax=$(printf 'import RkProofs.RustPtCross\nimport RkProofs.RustCheckSpec\n%s\n' \
  "$(for t in walk_frame leaf_frame unmap_cross_root map_cross_root unmap_leaf_same map_leaf_same \
       rust_unmap_refines rust_map_refines; do echo "#print axioms RkProofs.RustPtCross.$t"; done
     echo "#print axioms RkProofs.RustCheckSpec.check_iff")" | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[pt-cross-lean] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[pt-cross-lean] FAIL: non-standard axiom"; exit 1; fi
[ "$(grep -c 'depends on axioms\|does not depend on any axioms' <<<"$ax")" = 9 ] \
  || { echo "$ax"; echo "[pt-cross-lean] FAIL: missing theorem"; exit 1; }

# Sandbox: built RkProofs oleans + form-lang package; mutated modules are
# regenerated and recompiled there, the stock build is untouched.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/RkProofs"
cp .lake/build/lib/lean/RkProofs/*.olean "$tmp/RkProofs/"
cp RkProofs/RustPtCross.lean RkProofs/RustCheckSpec.lean "$tmp/RkProofs/"
LP="$tmp:$LEAN_DIR/.lake/packages/form-lang/.lake/build/lib/lean"
compile() { local f
  for f in "$@"; do
    (cd "$tmp" && LEAN_PATH="$LP" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
    if grep -q 'error' "$tmp/last.log"; then return 1; fi
  done; }
build_pt() {  # $1 = pt_core.rs; 0 = proofs hold, 1 = broken, 2 = extractor rejected
  PT_SRC="$1" PT_LEAN_OUT="$tmp/RkProofs/RustPtGen.lean" python3 "$X" --write >"$tmp/last.log" 2>&1 || return 2
  compile RustPtGen RustPtCross; }
build_sd() {  # $1 = sidedoor.rs
  SIDEDOOR_SRC="$1" SIDEDOOR_HAL_SRC="$(dirname "$SD")/sidedoor_hal.rs" KERNEL_SRC_DIR="$(dirname "$SD")" \
    SIDEDOOR_LEAN_OUT="$tmp/sd/RustSidedoorGen.lean" SIDEDOOR_PINS="$tmp/pins.txt" \
    python3 "$SX" --write >"$tmp/last.log" 2>&1 || return 2
  cp "$tmp/sd/RustSidedoorGen.lean" "$tmp/RkProofs/"
  compile RustSidedoorGen RustCheckSpec; }
mkdir -p "$tmp/sd"
build_pt "$SRC" || { cat "$tmp/last.log"; echo "[pt-cross-lean] FAIL: control (pt) does not compile in sandbox"; exit 1; }
build_sd "$SD" || { cat "$tmp/last.log"; echo "[pt-cross-lean] FAIL: control (check) does not compile in sandbox"; exit 1; }
echo "[pt-cross-lean] control compiles in sandbox"

verdict() {  # label rc
  case $2 in
    0) echo "[pt-cross-lean] FAIL: Lean proofs survived mutant: $1"; exit 1;;
    2) echo "[pt-cross-lean] mutant rejected by extractor (ok): $1";;
    *) echo "[pt-cross-lean] mutant killed: $1"; grep -m1 -o 'error[^:]*: .\{0,90\}' "$tmp/last.log" | sed 's/^/    /' || true;;
  esac; }

echo "[pt-cross-lean] pt_core mutants"
N='/^pub(crate) fn next_or_alloc/,/^}/'
MP='/^pub(crate) fn map_4k_soft_in/,/^}/'
U='/^pub(crate) fn unmap_4k_entry_in/,/^}/'
pt_mutants=(
  "$N"'s/^        return Ok(entry \& ADDR);/        return Ok(entry);/|next_or_alloc descends through an unmasked entry'
  "$N"'s/fresh | FLAG_PRESENT | FLAG_WRITABLE | user_bit/fresh | FLAG_PRESENT | FLAG_WRITABLE | FLAG_HUGE | user_bit/|fresh link marked huge (allocated table unreachable)'
  "$N"'s/m.write(table, index, entry | user_bit);/m.write(table, index, entry | user_bit | FLAG_HUGE);/|U promotion clobbers the link'
  "$N"'s/^    Ok(fresh)$/    Ok(entry \& ADDR)/|next_or_alloc returns the stale (non-present) entry instead of the fresh table'
  "$MP"'s/    let r3 = next_or_alloc(m, root, p4_index(vaddr), user_bit);/    let r3 = next_or_alloc(m, root, p4_index(vaddr), user_bit); m.write(root, 511, 0);/|map scribbles another PML4 slot'
  "$MP"'s/    let r2 = next_or_alloc(m, p3, p3_index(vaddr), user_bit);/    let r2 = next_or_alloc(m, root, p3_index(vaddr), user_bit);/|map writes level 1 into the root'
  "$MP"'s/    m.write(p1, p1_index(vaddr), leaf);/    m.write(old \& ADDR, p1_index(vaddr), leaf);/|map writes the leaf through the replaced entry'
  "$MP"'s/    let user_bit = flags.0 \& FLAG_USER;/    let user_bit = flags.0;/|map promotes every flag bit into upper links'
  "$U"'s/    m.write(table, p1_index(vaddr), 0);/    m.write(e1 \& ADDR, p1_index(vaddr), 0);/|unmap zeroes a cell of the unmapped frame'
)
for e in "${pt_mutants[@]}"; do
  m=${e%|*}; label=${e##*|}
  sed "$m" "$SRC" > "$tmp/pt_core.rs"
  if cmp -s "$tmp/pt_core.rs" "$SRC"; then echo "[pt-cross-lean] FAIL: mutant did not apply: $label"; exit 1; fi
  if PT_SRC="$tmp/pt_core.rs" python3 "$X" --check >/dev/null 2>&1; then
    echo "[pt-cross-lean] FAIL: drift check missed: $label"; exit 1; fi
  rc=0; build_pt "$tmp/pt_core.rs" || rc=$?; verdict "$label" $rc
done

echo "[pt-cross-lean] sidedoor check mutants"
C='/    pub fn check(/,/^    }/'
sd_mutants=(
  "$C"'s/cap.mint_no < self.revoked_below || //|check ignores revocation'
  "$C"'s/ || cap.tenant != owner//|check ignores the owner'
  "$C"'s/ || cap.rights \& right != right//|check ignores rights'
  "$C"'s/cap.rights \& right != right/cap.rights \& right == 0/|check accepts any overlapping right'
  "$C"'s/cap.mint_no < self.revoked_below/cap.mint_no + 1 < self.revoked_below/|check off-by-one on revocation'
)
for e in "${sd_mutants[@]}"; do
  m=${e%|*}; label=${e##*|}
  sed "$m" "$SD" > "$tmp/sidedoor.rs"
  if cmp -s "$tmp/sidedoor.rs" "$SD"; then echo "[pt-cross-lean] FAIL: mutant did not apply: $label"; exit 1; fi
  if SIDEDOOR_SRC="$tmp/sidedoor.rs" python3 "$SX" --check >/dev/null 2>&1; then
    echo "[pt-cross-lean] FAIL: drift check missed: $label"; exit 1; fi
  rc=0; build_sd "$tmp/sidedoor.rs" || rc=$?; verdict "$label" $rc
done
echo "[pt-cross-lean] PASS"
