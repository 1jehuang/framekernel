#!/usr/bin/env bash
# Lean <-> Rust link gate for the side door (docs/LEAN-RUST-LINK.md).
#
# 1. Drift: sidedoor.rs must still generate exactly ~/form-lang/FormLang/
#    RustSidedoorGen.lean, and hand-mirrored fns must match their pinned hashes.
# 2. Proof: FormLang.RustLink (Tenancy theorems instantiated with the Rust code)
#    builds with no sorry and only standard axioms.
# 3. Mutants: each semantic mutation of sidedoor.rs below must make the Lean
#    proofs FAIL (so the link is not vacuous) and the drift check fail.
# Light: a few seconds of Lean elaboration once form-lang is built.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORM="${FORM_LANG:-$HOME/form-lang}"
export FORM_LANG="$FORM"
X="$ROOT/scripts/sidedoor-lean-extract.py"
SRC="${SIDEDOOR_SRC:-$ROOT/crates/kernel/src/sidedoor.rs}"
export SIDEDOOR_HAL_SRC="${SIDEDOOR_HAL_SRC:-$(dirname "$SRC")/sidedoor_hal.rs}"
export HAL_SRC="${HAL_SRC:-$ROOT/crates/hal/src}"
export SIDEDOOR_SRC="$SRC"

echo "[lean-link] drift check"
python3 "$X" --check

echo "[lean-link] lake build FormLang.RustLink FormLang.RustLink2 FormLang.RustHalLink FormLang.RustTenancyLink"
(cd "$FORM" && lake build FormLang.RustLink FormLang.RustLink2 FormLang.RustHalLink FormLang.RustTenancyLink >/dev/null)
ax=$(cd "$FORM" && printf 'import FormLang.RustLink2\nimport FormLang.RustHalLink\nimport FormLang.RustTenancyLink\n%s\n%s\n%s\n%s\n' \
  "$(for t in linux_run_exact rk_linux_zero_cost check_sound restrict_sub rk_cap_tenant_scoped \
      rk_share_public_only rk_cross_tenant_flush_unskippable snapshotCost_le rk_snapshot_o1 \
      restoreOk_owner rk_restore_owner_only shared_always_flushes unaware_always_flushes \
      rk_unaware_linux_only linuxRef_cost rk_quota_bounds_aware; do echo "#print axioms FormLang.RustLink.$t"; done)" \
  "$(for t in linuxRunM_eff rk_lcode_extracted linuxRunM_embed restore_owner_only budgetCharge_ok budgetCharge_err_unchanged casMap_acl \
      casMap_budget drain_ok unmapDeferred_defers_only_safe snapshot_ok mmapPopulate_alloc_fail \
      linuxRunM_matches_mirror restore_matches_mirror unmapDeferred_matches_mirror \
      addThread_ok becomeAware_ok call_total drain_total snapshot_total casMap_cost rk_cShare_extracted rk_cSnap_extracted addC_eq_release; do
      echo "#print axioms FormLang.RustLink2.$t"; done)" \
  "$(for t in stale_ops_no_tlb flush_free_sound alloc_free_sound zero_free_sound switchRoot_only_cr3; do
      echo "#print axioms FormLang.RustHalLink.$t"; done)" \
  "$(for t in admitted_wf rust_admitted_refines checkM_ok; do
      echo "#print axioms FormLang.RustTenancyLink.$t"; done)" \
  | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[lean-link] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[lean-link] FAIL: non-standard axiom"; exit 1; fi

echo "[lean-link] mutants (each must break the Lean link)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/FormLang"
cp "$FORM/FormLang/RustLink.lean" "$FORM/FormLang/RustRuntime.lean" "$FORM/FormLang/RustLink2.lean" "$tmp/FormLang/"
LP="$tmp:$FORM/.lake/build/lib/lean"
mutants=(
  's/pub const FLUSH: Cost = c(0, 0, 0, 1, 0, 0);/pub const FLUSH: Cost = c(0, 0, 0, 0, 0, 0);/'
  's/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages).add(price::FLUSH),/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages),/'
  's/self.charge(price::MAP_4K);/self.charge(price::REMAP_4K);/'
  's/|| cap.tenant != owner //'
  's/rights: self.rights \& keep,/rights: self.rights | keep,/'
  's/        if d.tenant != tok.owner {/        if false \&\& d.tenant != tok.owner {/'
  's/Visibility::Private(t) if t == d.tenant => {}/Visibility::Private(t) if t == t => {}/'
  's/Some(u) if u <= self.max =>/Some(u) if u <= self.max + 1 =>/'
  's/        if shared_cross_tenant || !d.may_defer() {/        if !d.may_defer() {/'
)
for m in "${mutants[@]}"; do
  sed "$m" "$SRC" > "$tmp/sidedoor.rs"
  if cmp -s "$tmp/sidedoor.rs" "$SRC"; then echo "[lean-link] mutant did not apply: $m"; exit 1; fi
  if SIDEDOOR_SRC="$tmp/sidedoor.rs" python3 "$X" --check >/dev/null 2>&1; then
    echo "[lean-link] FAIL: drift check missed mutant: $m"; exit 1; fi
  if ! SIDEDOOR_SRC="$tmp/sidedoor.rs" SIDEDOOR_LEAN_OUT="$tmp/FormLang/RustSidedoorGen.lean" \
       SIDEDOOR_PINS="$tmp/pins.txt" python3 "$X" --write >/dev/null 2>&1; then
    echo "[lean-link] mutant rejected by extractor (ok): $m"; continue; fi
  ok=1
  (cd "$FORM" && LEAN_PATH="$LP" lean "$tmp/FormLang/RustSidedoorGen.lean" \
      -o "$tmp/FormLang/RustSidedoorGen.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustLink.lean" -o "$tmp/FormLang/RustLink.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustRuntime.lean" -o "$tmp/FormLang/RustRuntime.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustSidedoorOps.lean" -o "$tmp/FormLang/RustSidedoorOps.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustLink2.lean" >/dev/null 2>&1) || ok=0
  if [[ $ok == 1 ]]; then echo "[lean-link] FAIL: Lean proofs survived mutant: $m"; exit 1; fi
  echo "[lean-link] mutant killed: $m"
done

echo "[lean-link] HAL mutants on sidedoor_hal.rs (each must break RustHalLink)"
cp "$FORM/FormLang/RustHalLink.lean" "$tmp/FormLang/"
hal_mutants=(
  's/if let Some(l) = hal::paging::unmap_4k_stale(page) {/if let Some(l) = hal::paging::unmap_4k(page).map(|_| unreachable!()) {/'
  's/hal::paging::switch_pml4(hal::paging::active_pml4());/hal::paging::switch_pml4(hal::paging::active_pml4()); let _ = hal::mm::alloc_frame_charged();/'
)
for m in "${hal_mutants[@]}"; do
  sed "$m" "$SIDEDOOR_HAL_SRC" > "$tmp/sidedoor_hal.rs"
  if cmp -s "$tmp/sidedoor_hal.rs" "$SIDEDOOR_HAL_SRC"; then echo "[lean-link] HAL mutant did not apply: $m"; exit 1; fi
  if SIDEDOOR_HAL_SRC="$tmp/sidedoor_hal.rs" python3 "$X" --check >/dev/null 2>&1; then
    echo "[lean-link] FAIL: drift check missed HAL mutant: $m"; exit 1; fi
  SIDEDOOR_HAL_SRC="$tmp/sidedoor_hal.rs" SIDEDOOR_LEAN_OUT="$tmp/FormLang/RustSidedoorGen.lean" \
    SIDEDOOR_PINS="$tmp/pins.txt" python3 "$X" --write >/dev/null
  ok=1
  (cd "$FORM" && LEAN_PATH="$LP" lean "$tmp/FormLang/RustSidedoorGen.lean" -o "$tmp/FormLang/RustSidedoorGen.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustHalCostGen.lean" -o "$tmp/FormLang/RustHalCostGen.olean" >/dev/null 2>&1 &&
   LEAN_PATH="$LP" lean "$tmp/FormLang/RustHalLink.lean" >/dev/null 2>&1) || ok=0
  if [[ $ok == 1 ]]; then echo "[lean-link] FAIL: HAL proofs survived mutant: $m"; exit 1; fi
  echo "[lean-link] HAL mutant killed: $m"
done
echo "[lean-link] PASS"
