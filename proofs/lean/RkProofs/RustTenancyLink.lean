import RkProofs.RustLink2
import FormLang.TenancyLink2
import RkProofs.RustHalCostGen

/-!
# (f) Rust-side admission discharges the TenancyLink2 hypotheses

`TenancyLink2.hw_refines_kernel2` / `full_end_to_end` assume the trace is
well formed (`WF`): every Linux access and every side-door access targets an
address owned by the issuing tenant, side programs contain no raw `.cold`, and
branch conditions read only the tenant's own memory (`OwnC`).

Here we state the Rust side's admission discipline and show it implies `WF`:
an access is admitted only when the extracted capability check
`check k cap (own addr) right` passes for a capability held by the issuing
tenant (the `self.check(cap, owner, right)?` / `checkM` gate in `sidedoor.rs`,
with `owner` = page owner, which is what `hal::uaccess` range-containment
establishes). The extracted `checkM` passing is exactly `check = true`
(`checkM_ok`), and `check_sound` makes the capability's tenant the page owner.
Tenants are Rust tenant ids (`Nat`).
-/

namespace FormLang.RustTenancyLink
open FormLang FormLang.RustGen FormLang.RustLink2
open FormLang.Tenancy FormLang.Tenancy.Link2

variable (n : Nat) (own : Nat → Nat) (k : KernelSt) (r : Nat)

/-- Rust admission of a side-door program for capability `cap`. -/
def UAdm (u : Nat) (cap : SideCap) : Prog VOp VSt → Prop
  | .op (.acc o) => check k cap (own o.addr) r = true
  | .op .cold => False
  | .skip => True
  | .seq p q => UAdm u cap p ∧ UAdm u cap q
  | .ite c p q => OwnC own u c ∧ UAdm u cap p ∧ UAdm u cap q
  | .rep _ p => UAdm u cap p

/-- Rust admission of a kernel op: the issuing tenant holds a capability that
passes the extracted check against the owner of every address it touches. -/
def OpAdm : (kp n).Op Nat → Prop
  | .lin u l => ∃ cap : SideCap, cap.tenant = u ∧ check k cap (own l.addr) r = true
  | .side u q => ∃ cap : SideCap, cap.tenant = u ∧ UAdm own k r u cap q
  | _ => True

theorem uadm_wq {u : Nat} {cap : SideCap} (hu : cap.tenant = u) :
    ∀ q, UAdm own k r u cap q → Wq own u q
  | .op (.acc o), h => by
      show own o.addr = u; rw [← hu]; exact ((RustLink.check_sound h).1).symm
  | .op .cold, h => h.elim
  | .skip, _ => trivial
  | .seq p q, h => ⟨uadm_wq hu p h.1, uadm_wq hu q h.2⟩
  | .ite _ p q, h => ⟨h.1, uadm_wq hu p h.2.1, uadm_wq hu q h.2.2⟩
  | .rep _ p, h => uadm_wq hu p h

theorem opAdm_ok (o : (kp n).Op Nat) (h : OpAdm n own k r o) : OkOp n own o := by
  cases o with
  | lin u l => obtain ⟨cap, hu, hc⟩ := h; show own l.addr = u; rw [← hu]; exact (RustLink.check_sound hc).1.symm
  | side u q => obtain ⟨cap, hu, hq⟩ := h; exact uadm_wq own k r hu q hq
  | _ => trivial

/-- **Rust admission ⇒ `WF`.** -/
theorem admitted_wf (t : List ((kp n).Op Nat)) (h : ∀ o ∈ t, OpAdm n own k r o) : WF n own t :=
  fun o ho => opAdm_ok n own k r o (h o ho)

/-- **Hardware refinement for Rust-admitted traces** (`hw_refines_kernel2`
with its `WF` hypothesis discharged by the Rust capability gate). -/
theorem rust_admitted_refines (u : Nat) (t : List ((kp n).Op Nat))
    (h : ∀ o ∈ t, OpAdm n own k r o) (s : SetHw.S Nat) :
    hobs n own u t (h0 s) = view u (((kp n).Kernel Nat).run (t.map (liftOp n)) ((kp n).init (v0 s))) :=
  hw_refines_kernel2 n own u t (admitted_wf n own k r t h) s

/-- The extracted `checkM` gate succeeding is exactly the `check` used by `OpAdm`. -/
theorem checkM_ok {cap : SideCap} {owner right : Nat} {s s' : W} {a : Unit}
    (h : run (checkM cap owner right) s = (.ok a, s')) : check s.kern cap owner right = true := by
  simp only [checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  by_cases hc : check s.kern cap owner right = true
  · exact hc
  · simp [hc] at h

/-- Sufficient condition for `OwnC`: a branch that reads only register/cache/TLB
state (no memory), e.g. the side door's census/pending-flush tests. -/
theorem ownC_of_nomem (u : Nat) (c : VSt → Bool)
    (hc : ∀ s s' : VSt, s.reg = s'.reg → s.cache = s'.cache → s.tlb = s'.tlb → c s = c s') :
    OwnC own u c := fun s s' _ hr hca ht => hc s s' hr hca ht

/-! ### (g) Owner-of-page from the extracted uaccess gate

Each tenant runs in its own address space; globally, tenant `u`'s user window
is the slab `[u * USER_MAX, (u+1) * USER_MAX)` (`glob u va`). Ownership is then
`ownU a = a / USER_MAX`, no longer an arbitrary `own`. An access is admitted
when its user address lies in a range that passed the extracted
`hal::uaccess::is_valid_user_range` (which every usercopy runs first:
`copyGated`, extractor-checked). The remaining model assumption is the
per-tenant address-space separation itself (`glob`), i.e. each tenant's CR3. -/

def glob (u va : Nat) : Nat := u * USER_MAX + va
def ownU (a : Nat) : Nat := a / USER_MAX

theorem uaccess_core_agree : isValidUserRange = isValidUserRangeCore := rfl

/-- Every byte of a range accepted by the extracted gate is a user address below `USER_MAX`. -/
theorem valid_in_window {p len i : Nat} (h : isValidUserRange p len = true) (hi : i < len) :
    p + i < USER_MAX := by
  unfold isValidUserRange at h
  have hl : len ≠ 0 := by omega
  simp only [hl, ↓reduceIte] at h
  split at h
  · exact absurd h (by simp)
  · split at h
    · have := of_decide_eq_true h; omega
    · exact absurd h (by simp)

theorem ownU_glob {u va : Nat} (h : va < USER_MAX) : ownU (glob u va) = u := by
  unfold ownU glob
  have hp : 0 < USER_MAX := by decide
  rw [Nat.mul_comm, Nat.mul_add_div hp, Nat.div_eq_of_lt h, Nat.add_zero]

/-- A byte reached through the uaccess gate in `u`'s address space is owned by `u`. -/
def UAcc (u a : Nat) : Prop := ∃ va len i, isValidUserRange va len = true ∧ i < len ∧ a = glob u (va + i)

theorem uacc_own {u a : Nat} (h : UAcc u a) : ownU a = u := by
  obtain ⟨va, len, i, hv, hi, rfl⟩ := h; exact ownU_glob (valid_in_window hv hi)

def UAdmU (u : Nat) : Prog VOp VSt → Prop
  | .op (.acc o) => UAcc u o.addr
  | .op .cold => False
  | .skip => True
  | .seq p q => UAdmU u p ∧ UAdmU u q
  | .ite c p q => OwnC ownU u c ∧ UAdmU u p ∧ UAdmU u q
  | .rep _ p => UAdmU u p

theorem uadmU_wq {u : Nat} : ∀ q, UAdmU u q → Wq ownU u q
  | .op (.acc _), h => uacc_own h
  | .op .cold, h => h.elim
  | .skip, _ => trivial
  | .seq p q, h => ⟨uadmU_wq p h.1, uadmU_wq q h.2⟩
  | .ite _ p q, h => ⟨h.1, uadmU_wq p h.2.1, uadmU_wq q h.2.2⟩
  | .rep _ p, h => uadmU_wq p h

def OpAdmU : (kp n).Op Nat → Prop
  | .lin u l => UAcc u l.addr
  | .side u q => UAdmU u q
  | _ => True

/-- **uaccess-admitted traces are well formed** with the derived owner `ownU`. -/
theorem uaccess_wf (t : List ((kp n).Op Nat)) (h : ∀ o ∈ t, OpAdmU n o) : WF n ownU t := by
  intro o ho
  have := h o ho
  cases o with
  | lin u l => exact uacc_own this
  | side u q => exact uadmU_wq q this
  | _ => trivial

/-- Hardware refinement for traces whose every access passed the extracted uaccess gate. -/
theorem rust_uaccess_refines (u : Nat) (t : List ((kp n).Op Nat))
    (h : ∀ o ∈ t, OpAdmU n o) (s : SetHw.S Nat) :
    hobs n ownU u t (h0 s) = view u (((kp n).Kernel Nat).run (t.map (liftOp n)) ((kp n).init (v0 s))) :=
  hw_refines_kernel2 n ownU u t (uaccess_wf n t h) s

end FormLang.RustTenancyLink
