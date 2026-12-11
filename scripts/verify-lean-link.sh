#!/usr/bin/env bash
# Lean <-> Rust link gate for the side door (docs/LEAN-RUST-LINK.md).
#
# 1. Drift: sidedoor.rs must still generate exactly proofs/lean/RkProofs/
#    RustSidedoorGen.lean, and hand-mirrored fns must match their pinned hashes.
# 2. Proof: FormLang.RustLink (Tenancy theorems instantiated with the Rust code)
#    builds with no sorry and only standard axioms.
# 3. Mutants: each semantic mutation of sidedoor.rs below must make the Lean
#    proofs FAIL (so the link is not vacuous) and the drift check fail.
# Light: a few seconds of Lean elaboration once form-lang is built.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEAN="$ROOT/proofs/lean"
X="$ROOT/scripts/sidedoor-lean-extract.py"
SRC="${SIDEDOOR_SRC:-$ROOT/crates/kernel/src/sidedoor.rs}"
export SIDEDOOR_HAL_SRC="${SIDEDOOR_HAL_SRC:-$(dirname "$SRC")/sidedoor_hal.rs}"
export HAL_SRC="${HAL_SRC:-$ROOT/crates/hal/src}"
export SIDEDOOR_SRC="$SRC"
export KERNEL_SRC_DIR="${KERNEL_SRC_DIR:-$(dirname "$SRC")}"

echo "[lean-link] drift check"
python3 "$X" --check
python3 "$ROOT/scripts/verus_facts_lean.py" --check
"$ROOT/scripts/verify-pt-cross-lean.sh"  # pt_core map/unmap cross-root + sidedoor check in Lean, + mutants
"$ROOT/scripts/verify-snapshot-lean.sh"  # snapshot freeze/thaw/fork isolation, reseed, clock + mutants
"$ROOT/scripts/verify-isolation-lean.sh"  # composed isolation machine: extracted ops (C2/C3 discharged) + mutants
"$ROOT/scripts/verify-cost-lean.sh"  # cost bounds + billing + mutants
"$ROOT/scripts/verify-pt-walk-lean.sh"  # pt_core walker == MMU spec in Lean, + mutants
# form-lang's generated isolationFacts must be the repo's reviewed pin.
python3 - "$LEAN/RkProofs/RustHalCostGen.lean" "$ROOT/scripts/isolation-facts.pinned" <<'PY'
import sys
g, p = open(sys.argv[1]).read(), open(sys.argv[2]).read()
if p not in g: sys.exit("[lean-link] FAIL: RkProofs isolationFacts != scripts/isolation-facts.pinned")
PY

echo "[lean-link] lake build RkProofs (proofs/lean)"
(cd "$LEAN" && lake build RkProofs >/dev/null)
ax=$(cd "$LEAN" && printf 'import RkProofs\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "$(for t in linux_run_exact linuxRunP_eq linuxRunP_exact rk_linux_zero_cost check_sound restrict_sub rk_cap_tenant_scoped \
      rk_share_public_only rk_cross_tenant_flush_unskippable snapshotCost_le rk_snapshot_o1 \
      restoreOk_owner rk_restore_owner_only shared_always_flushes unaware_always_flushes \
      rk_unaware_linux_only linuxRef_cost rk_quota_bounds_aware; do echo "#print axioms FormLang.RustLink.$t"; done)" \
  "$(for t in linuxRunM_eff rk_lcode_extracted linuxRunM_embed restore_owner_only budgetCharge_ok budgetCharge_err_unchanged casMap_acl \
      casMap_budget drain_ok unmapDeferred_defers_only_safe snapshot_ok mmapPopulate_alloc_fail \
      linuxRunM_matches_mirror restore_matches_mirror unmapDeferred_matches_mirror \
      addThread_ok becomeAware_ok call_total drain_total snapshot_total casMap_cost rk_cShare_extracted rk_cSnap_extracted addC_eq_release; do
      echo "#print axioms FormLang.RustLink2.$t"; done)" \
  "$(for t in stale_ops_no_tlb flush_free_sound alloc_free_sound zero_free_sound stale_ops_unshare_excess switchRoot_only_cr3 munmap_excess mprotect_excess mmap_excess; do
      echo "#print axioms FormLang.RustHalLink.$t"; done)" \
  "$(for t in admitted_wf rust_admitted_refines checkM_ok uaccess_core_agree valid_in_window uacc_own uaccess_wf rust_uaccess_refines; do
      echo "#print axioms FormLang.RustTenancyLink.$t"; done)" \
  "$(for t in inv_step reach_inv sep frameOwner_eq pacc_own paging_wf rust_paging_refines verus_facts_pinned; do
      echo "#print axioms FormLang.RustAddrSpace.$t"; done)" \
  "$(for t in noninterference ni_gen consistent respect tstep_view publish_view good_step memory_isolated \
      files_isolated pids_isolated shm_isolated cpu_isolated dma_isolated reachable_mem isolation_facts_pinned \
      roots_disjoint admitted_ok underP_eq quota_reach pid_reach spawn_first cpuCharge_exact statStep_mono; do
      echo "#print axioms FormLang.RustIsolation.$t"; done)" \
  "$(for t in purge_lift rk_tenant_isolation; do echo "#print axioms RkProofs.EndToEnd.$t"; done)" \
  | lake env lean --stdin 2>&1)
if grep -Eq 'sorryAx|error' <<<"$ax"; then echo "$ax"; echo "[lean-link] FAIL: sorry/error"; exit 1; fi
if grep -o 'axioms: \[[^]]*\]' <<<"$ax" | tr -d '[]' | tr ',' '\n' | sed 's/axioms://; s/ //g' \
   | grep -v '^$' | grep -vxE 'propext|Classical.choice|Quot.sound' | grep -q .; then
  echo "$ax"; echo "[lean-link] FAIL: non-standard axiom"; exit 1; fi
echo "[lean-link] mutants (each must break the Lean link)"
# Sandbox: a copy of the built oleans (form-lang dep + RkProofs); mutated modules are regenerated
# and the whole Rust-link chain recompiled there (`lean --root`), so the stock
# build is untouched. A control run (no mutation) must pass first, otherwise a
# "kill" would be vacuous.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/FormLang" "$tmp/RkProofs"
cp -r "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/FormLang/." "$tmp/FormLang/"
cp "$LEAN/.lake/packages/form-lang/.lake/build/lib/lean/FormLang.olean" "$tmp/" 2>/dev/null || true
cp "$LEAN/.lake/build/lib/lean/RkProofs/"*.olean "$tmp/RkProofs/"
for f in RustLink RustRuntime RustLink2 RustHalLink RustTenancyLink RustAddrSpace RustIsolationGen RustIsolation EndToEnd; do cp "$LEAN/RkProofs/$f.lean" "$tmp/RkProofs/"; done
CHAIN=(RustSidedoorGen RustRuntime RustSidedoorOps RustLink RustHalCostGen RustLink2 RustHalLink RustTenancyLink RustAddrSpace RustIsolationGen RustIsolation EndToEnd)
relean() {  # regenerate from the given env, then recompile the chain; 0 = all proofs hold
  env "$@" SIDEDOOR_LEAN_OUT="$tmp/RkProofs/RustSidedoorGen.lean" SIDEDOOR_PINS="$tmp/pins.txt" \
    python3 "$X" --write >/dev/null 2>&1 || return 2
  local f
  for f in "${CHAIN[@]}"; do
    (cd "$tmp" && LEAN_PATH="$tmp" lean --root="$tmp" "RkProofs/$f.lean" -o "RkProofs/$f.olean" >"$tmp/last.log" 2>&1) || return 1
  done
}
relean SIDEDOOR_SRC="$SRC" || { cat "$tmp/last.log"; echo "[lean-link] FAIL: control (unmutated) does not compile in sandbox"; exit 1; }
echo "[lean-link] control compiles in sandbox"
kill_check() {  # label, then env for relean
  local label=$1; shift
  if env "$@" python3 "$X" --check >/dev/null 2>&1; then echo "[lean-link] FAIL: drift check missed: $label"; exit 1; fi
  local rc=0; relean "$@" || rc=$?; case $rc in
    0) echo "[lean-link] FAIL: Lean proofs survived mutant: $label"; exit 1;;
    2) echo "[lean-link] mutant rejected by extractor (ok): $label"
       env "$@" SIDEDOOR_LEAN_OUT="$tmp/x.lean" SIDEDOOR_PINS="$tmp/p.txt" python3 "$X" --write 2>&1 | tail -1 | sed 's/^/    /' || true;;
    *) echo "[lean-link] mutant killed: $label"; grep -m1 -o 'error[^:]*: .\{0,100\}' "$tmp/last.log" | sed 's/^/    /' || true;;
  esac
}
mutants=(
  's/pub const FLUSH: Cost = c(0, 0, 0, 1, 0, 0);/pub const FLUSH: Cost = c(0, 0, 0, 0, 0, 0);/'
  's/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages).add(price::FLUSH),/LinuxOp::Munmap { pages } => price::UNMAP_4K.scale(pages),/'
  's/self.charge(price::MAP_4K);/self.charge(price::REMAP_4K);/'
  's/pub const UNMAP_4K: Cost = c(4, 1, 3, 0, 0, 3);/pub const UNMAP_4K: Cost = c(4, 1, 0, 0, 0, 0);/'
  's/pub const PROTECT_4K: Cost = c(4, 1, 3, 0, 0, 3);/pub const PROTECT_4K: Cost = c(4, 1, 3, 0, 0, 0);/'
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
  kill_check "$m" SIDEDOOR_SRC="$tmp/sidedoor.rs"
done

echo "[lean-link] HAL mutants on sidedoor_hal.rs"
hal_mutants=(
  's/if let Some(l) = hal::paging::unmap_4k_stale(page) {/if let Some(l) = hal::paging::unmap_4k(page).map(|_| unreachable!()) {/'
  's/hal::paging::switch_pml4(hal::paging::active_pml4());/hal::paging::switch_pml4(hal::paging::active_pml4()); let _ = hal::mm::alloc_frame_charged();/'
)
for m in "${hal_mutants[@]}"; do
  sed "$m" "$SIDEDOOR_HAL_SRC" > "$tmp/sidedoor_hal.rs"
  if cmp -s "$tmp/sidedoor_hal.rs" "$SIDEDOOR_HAL_SRC"; then echo "[lean-link] HAL mutant did not apply: $m"; exit 1; fi
  kill_check "$m" SIDEDOOR_SRC="$SRC" SIDEDOOR_HAL_SRC="$tmp/sidedoor_hal.rs"
done

echo "[lean-link] syscall mutant on linux_abi.rs"
ksrc=$(dirname "$SRC"); mkdir -p "$tmp/k"; cp -r "$ksrc/." "$tmp/k/"
m='s/        if let Err(e) = paging::try_unmap_owned_range(addr, pages, mm::dealloc_frame) {/        let _ = alloc_table(); if let Err(e) = paging::try_unmap_owned_range(addr, pages, mm::dealloc_frame) {/'
sed "$m" "$ksrc/linux_abi.rs" > "$tmp/k/linux_abi.rs"
if cmp -s "$tmp/k/linux_abi.rs" "$ksrc/linux_abi.rs"; then echo "[lean-link] syscall mutant did not apply"; exit 1; fi
kill_check "munmap allocates a page-table page (beyond its K-b3 unshare frame): $m" KERNEL_SRC_DIR="$tmp/k"
cp "$ksrc/linux_abi.rs" "$tmp/k/linux_abi.rs"

echo "[lean-link] uaccess mutants on the user-range gate (uaccess.rs re-exports pt_core's)"
mkdir -p "$tmp/h"; cp -r "$HAL_SRC/." "$tmp/h/"
ua_mutants=(
  'pt_core.rs|s/        Some(end) => end <= USER_MAX,/        Some(end) => end <= USER_MAX + 4096,/'
  'pt_core.rs|s/    if len == 0 || !is_valid_user_range(addr, len) {$/    if len == 0 {/'
  'pt_core.rs|s/^    match validate_copy_span(addr, len, check) {$/    let status0 = copy(); match validate_copy_span(addr, len, check) {/'
  'uaccess.rs|s/^        let first = crate::tlb::pinned_usercopy(|| {$/        let _ = (copy)(); let first = crate::tlb::pinned_usercopy(|| {/'
)
for e in "${ua_mutants[@]}"; do
  f=${e%%|*}; m=${e#*|}
  sed "$m" "$HAL_SRC/$f" > "$tmp/h/$f"
  if cmp -s "$tmp/h/$f" "$HAL_SRC/$f"; then echo "[lean-link] uaccess mutant did not apply: $m"; exit 1; fi
  kill_check "$f: $m" HAL_SRC="$tmp/h"
  cp "$HAL_SRC/$f" "$tmp/h/$f"
done

echo "[lean-link] address-space separation mutants on frame_spec.rs / pt_core.rs"
as_mutants=(
  'frame_spec.rs|s/    ensures inv(alloc(s, f)), !s.live.contains(f),/    ensures inv(alloc(s, f)),/'
  'frame_spec.rs|/fn lemma_free_private/,/^{/s/, !s.refs.dom().contains(f),/,/'
  'frame_spec.rs|/fn lemma_share/,/^{/s/, cnt(s.ptes, f) == 0,/,/'
  'pt_core.rs|s/^        soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0$/        true/'
)
for e in "${as_mutants[@]}"; do
  f=${e%%|*}; m=${e#*|}
  sed "$m" "$HAL_SRC/$f" > "$tmp/h/$f"
  if cmp -s "$tmp/h/$f" "$HAL_SRC/$f"; then echo "[lean-link] AS mutant did not apply: $m"; exit 1; fi
  kill_check "$f: $m" HAL_SRC="$tmp/h"
  cp "$HAL_SRC/$f" "$tmp/h/$f"
done
echo "[lean-link] isolation mutants (pinned Verus/Kani facts behind RustIsolation.noninterference)"
# Kani harnesses pinned into isolationFacts (scripts/verus_facts_lean.py); their
# own semantic mutants live in scripts/kani-sigmail-mutants.sh:
#   kani:sigmail.rs:prove_take_only_own_mail
#   kani:sigmail.rs:prove_take_only_own_unparks
iso_mutants=(
  'kernel|mount_path.rs|s/        path.len() > 0 \&\& path\[0\] == 0x2f$/        path.len() >= 0/'
  'kernel|sigmail.rs|s/        assert!(other.sigs == q_sigs);/        assert!(true);/'
  'kernel|sigmail.rs|s/        assert!(m.unpark.len() == 2);/        assert!(true);/'
  'hal|dma_ledger.rs|s/exists|i: int| 0 <= i < self.len \&\& self.pfn@\[i\] == p \&\& self.did@\[i\] == d/exists|i: int| 0 <= i < self.len \&\& self.pfn@[i] == p/'
)
for e in "${iso_mutants[@]}"; do
  IFS='|' read -r cr f m <<<"$e"; m=${e#*|*|}
  if [ "$cr" = hal ]; then d="$tmp/h"; o="$HAL_SRC"; else d="$tmp/k"; o="$ksrc"; fi
  cp "$o/$f" "$d/$f"; sed "$m" "$o/$f" > "$d/$f"
  if cmp -s "$d/$f" "$o/$f"; then echo "[lean-link] iso mutant did not apply: $m"; exit 1; fi
  kill_check "$f: $m" HAL_SRC="$tmp/h" KERNEL_SRC_DIR="$tmp/k"
  cp "$o/$f" "$d/$f"
done
echo "[lean-link] PASS"
