import FormLang.Tenancy
import RkProofs.RustSidedoorGen

/-!
# Link: rust-kernel `crates/kernel/src/sidedoor.rs` → the two-tier kernel theorems

`RustSidedoorGen.lean` is generated from the Rust source by
`rust-kernel/scripts/sidedoor-lean-extract.py` (price list, `CountingMapper`
charges, `LinuxOp`, `linux_price`, `linux_run`, rights, `SideCap::restrict`,
`Kernel::check`, `Domain::may_defer`). `rust-kernel/scripts/verify-lean-link.sh`
regenerates it, fails on any difference, and rebuilds this file.

Here we instantiate `Tenancy.KParams` with the Rust definitions (`rk`) and derive,
for the Rust code, each `Tenancy` hypothesis/theorem:

* `linux_run_exact`: the extracted `linux_run` costs exactly `linux_price`
  (the Lean twin of Kani `sidedoor::proofs::linux_zero_cost`), hence
  `rk_linux_zero_cost`.
* `check_sound`, `restrict_*`, `rk_cap_tenant_scoped`.
* `rk_share_public_only`, `rk_cross_tenant_flush_unskippable`,
  `rk_snapshot_o1`, `rk_restore_owner_only`, `rk_unaware_linux_only`,
  `rk_quota_bounds_aware`, and the deferred-flush mirror lemmas.

Mirrors (`drainCost`, `snapshotCost`, `restoreOk`, `unmapDeferredCost`) are
written by hand; their Rust sources are pinned by hash in `RustGen.pins`.
-/

namespace FormLang.RustLink
open FormLang FormLang.Tenancy FormLang.RustGen

/-! ### Exact cost of the extracted Linux path -/

theorem iter_unit (p : Prog MCall Unit) : ∀ n,
    iterC (exec HalM.step p) n () = ((), scale (cost HalM p ()) n)
  | 0 => by simp [iterC, scale]; rfl
  | n + 1 => by
    simp only [iterC, seqC]
    rw [show (exec HalM.step p ()).1 = () from rfl, iter_unit p n]
    refine Prod.ext rfl (Cost.ext (funext fun r => ?_))
    show (cost HalM p ()).get r + (cost HalM p ()).get r * n = (cost HalM p ()).get r * (n + 1)
    rw [Nat.mul_succ]; omega

theorem cost_rep (p : Prog MCall Unit) (n : Nat) :
    cost HalM (.rep n p) () = scale (cost HalM p ()) n := by
  show (iterC (exec HalM.step p) n ()).2 = _; rw [iter_unit]

/-- **`linux_zero_cost`, Rust side**: the extracted `linux_run` charges exactly
the declared `linux_price` (sum of HAL list prices, no glue). -/
theorem linux_run_exact (op : LinuxOp) : cost HalM (linuxRun op) () = linuxPrice op := by
  cases op with
  | MmapPopulate n => exact cost_rep _ n
  | Munmap n => exact congrArg (· + FLUSH) (cost_rep (.op .unmap4k) n)
  | Mprotect n => exact congrArg (· + FLUSH) (cost_rep (.op .protect4k) n)
  | Rw n => rfl

/-! ### The Rust kernel as a `KParams` instance -/

/-- World switch: `on_tenant_switch` drains, at most one flush. -/
def piRK : Cost Res := FLUSH

/-- `rk`: Linux tier = extracted `linux_run`; share = one-page `cas_map`
(`MAP_4K`, zero-copy); snapshot = `drain` + `switch_root` bound. -/
def rk : KParams Res HalM where
  out _ := 0
  LOp := LinuxOp
  lcode := linuxRun
  pub f := f
  install _ s := s
  cShare := MAP_4K
  cSnap := SNAPSHOT_ROOT + FLUSH
  π := piRK

variable {Tn : Type} [DecidableEq Tn]

theorem rk_linux_zero_cost (u : Tn) (l : LinuxOp) (p : Part Unit) :
    (rk.kstep (.lin u l) p).2.2 = rk.π + linuxPrice l := by
  show rk.π + cost HalM (linuxRun l) () = _; rw [linux_run_exact]

/-! ### Capabilities (`Kernel::check`, `SideCap::restrict`) -/

theorem check_sound {k : KernelSt} {cap : SideCap} {owner right : Nat}
    (h : check k cap owner right = true) :
    cap.tenant = owner ∧ cap.rights &&& right = right ∧ k.revoked_below ≤ cap.mint_no := by
  simp only [check, Bool.not_eq_true', Bool.or_eq_false_iff, decide_eq_false_iff_not,
    bne_eq_false_iff_eq] at h
  obtain ⟨⟨h1, h2⟩, h3⟩ := h
  exact ⟨by simpa using h2, by simpa using h3, by omega⟩

theorem restrict_tenant (c : SideCap) (keep : Nat) : (restrict c keep).tenant = c.tenant := rfl
theorem restrict_mint (c : SideCap) (keep : Nat) : (restrict c keep).mint_no = c.mint_no := rfl

/-- `restrict` never adds a right. -/
theorem restrict_sub (c : SideCap) (keep r : Nat) (h : (restrict c keep).rights &&& r = r) :
    c.rights &&& r = r := by
  apply Nat.eq_of_testBit_eq; intro i
  have := congrArg (fun x => x.testBit i) h
  simp only [restrict, Nat.testBit_and] at this ⊢
  cases hc : c.rights.testBit i <;> cases hr : r.testBit i <;> simp_all

/-- Every side-door op of the instance is a `KOp` owned by a tenant; a Rust op
that passed `check` on an object owned by `cap.tenant` is translated to a `KOp`
with that owner, so `cap_tenant_scoped` gives: no other tenant's partition,
snapshots, or seed change. -/
theorem rk_cap_tenant_scoped {k : KernelSt} {cap : SideCap} {owner right : Nat}
    (hc : check k cap owner right = true) (o : rk.Op Nat) (ho : rk.owner o = owner)
    (kk : Nat → Part Unit) (v : Nat) (hv : v ≠ cap.tenant) :
    ((rk.Kernel Nat).step o kk).1 v = kk v :=
  rk.cap_tenant_scoped o kk v (by rw [ho, ← (check_sound hc).1]; exact hv)

/-! ### Sharing, flush, snapshot, restore -/

theorem rk_share_public_only (u : Tn) (f : Nat) (k : Tn → Part Unit) :
    ((rk.Kernel Tn).step (.share u f) k).2.2 = piRK + MAP_4K :=
  (rk.share_public_only u f k).2

/-- Every op, including the side door, pays the world-switch flush. -/
theorem rk_cross_tenant_flush_unskippable (o : rk.Op Tn) (p : Part Unit) :
    1 ≤ ((rk.kstep o p).2.2).get .flush :=
  Nat.le_trans (by decide) (rk.cross_tenant_flush_unskippable o p .flush)

/-- Mirror of `drain` (pinned): one flush iff something is pending. -/
def drainCost (pending : Nat) (cross : Bool) : Cost Res :=
  if pending ≠ 0 ∨ cross = true then FLUSH else 0

/-- Mirror of `Kernel::snapshot`/`restore` after `check`: `drain`, `switch_root`. -/
def snapshotCost (pending : Nat) (cross : Bool) : Cost Res := drainCost pending cross + SNAPSHOT_ROOT

/-- **`sidedoor_snapshot_o1`, Rust side**: for any pending count, the cost is at
most `rk.cSnap`, a constant independent of workspace size. -/
theorem snapshotCost_le (pending : Nat) (cross : Bool) : snapshotCost pending cross ≤ rk.cSnap := by
  intro r; unfold snapshotCost drainCost
  split <;> cases r <;> decide

theorem rk_snapshot_o1 (u : Tn) (j : Nat) (p : Part Unit) :
    (rk.kstep (.snap u j) p).2.2 = piRK + (SNAPSHOT_ROOT + FLUSH) := rfl

/-- Mirror of `Kernel::restore`'s guard (pinned): `check(cap, tok.owner, R_RESTORE)`
and `d.tenant == tok.owner`. -/
def restoreOk (k : KernelSt) (cap : SideCap) (tokOwner dTenant : Nat) : Bool :=
  check k cap tokOwner R_RESTORE && dTenant == tokOwner

theorem restoreOk_owner {k : KernelSt} {cap : SideCap} {o d : Nat} (h : restoreOk k cap o d = true) :
    cap.tenant = o ∧ d = o := by
  simp only [restoreOk, Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨(check_sound h.1).1, h.2⟩

theorem rk_restore_owner_only (u : Tn) (t : List (rk.Op Tn)) (k : Tn → Part Unit) :
    (rk.Kernel Tn).final t k u = (rk.Kernel Tn).final ((rk.Kernel Tn).purge u t) k u :=
  rk.restore_owner_only u t k

/-! ### Deferred flush and unaware tenants -/

/-- Mirror of `unmap_deferred` after `check` (pinned): flush count issued now. -/
def unmapDeferredFlushes (shared : Bool) (unaware : Nat) : Nat :=
  if shared = true ∨ mayDefer unaware = false then 1 else 0

theorem shared_always_flushes (unaware : Nat) : unmapDeferredFlushes true unaware = 1 := by
  simp [unmapDeferredFlushes]

theorem unaware_always_flushes (shared : Bool) (unaware : Nat) (h : 0 < unaware) :
    unmapDeferredFlushes shared unaware = 1 := by
  have : mayDefer unaware = false := by simp [mayDefer]; omega
  simp [unmapDeferredFlushes, this]

theorem rk_unaware_linux_only (u : Tn) (t : List (rk.Op Tn)) (hu : rk.Unaware u t) (s0 : Unit) :
    view u ((rk.Kernel Tn).run t (rk.init s0)) =
      (view u (((rk.linuxRef Tn).toDesign rk.out).run (rk.linOps u t) s0)).map
        (fun x => (x.1, rk.π + x.2)) :=
  rk.unaware_linux_only u t hu s0

/-- What the unaware tenant pays per syscall in that reference run is the Rust
`linux_price`. -/
theorem linuxRef_cost (u : Tn) (l : LinuxOp) (s : Unit) :
    (((rk.linuxRef Tn).toDesign rk.out).step (u, l) s).2.2 = linuxPrice l :=
  linux_run_exact l

theorem rk_quota_bounds_aware (sur : rk.Op Tn → (Tn → Part Unit) → Cost Res) (q : Cost Res)
    (hq : ∀ o k, sur o k ≤ q) (u : Tn) (t : List (rk.Op Tn)) (k : Tn → Part Unit) :
    LRel (fun a b => a.1 = b.1 ∧ a.2 ≤ b.2 + q) (view u (((rk.loc Tn).withQuota sur).run t k))
      ((rk.loc Tn).lrun u t (k u)) :=
  (rk.loc Tn).quota_bounds_aware sur q hq u t k

end FormLang.RustLink
