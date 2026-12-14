import RkProofs.RustTenancyLink

/-!
# (h) Per-tenant address-space separation, derived

`RustTenancyLink.ownU` assumed each tenant's user window is a disjoint slab
(`glob`). Here ownership of a *physical frame* is derived from an
address-space machine whose step preconditions are exactly the Verus-proved
Rust lemmas, pinned by the extractor (`RustGen.verusFacts`, drift-checked
against `crates/hal/src/{frame_spec,pt_core}.rs`, proved by
`scripts/verify-verus.sh`):

* `frame_spec::lemma_alloc` (FA-1): an allocated frame was free, hence not
  live: `mapPriv` takes a non-live frame.
* `frame_spec::lemma_free_private` + FA-3 (`quiescent`): a frame is freed only
  with no PTE mapping it: `free` requires no mapping anywhere.
* `frame_spec::lemma_share` / FA-4: shared frames are registered
  (`refs`) and counted per PTE; `pt_core::soft_bits_admitted`: a
  `FLAG_SHARED` leaf is never a private/CoW leaf. Shared frames are the public
  read-only CAS exception (`mapShared`, the `kp` `.share` op).
* `pt_core::lemma_cross_root`: a map/unmap under root `a` leaves every
  translation under a root `b` whose user half is disjoint unchanged, so
  per-tenant maps update independently (`AS.map u` changes only for `u`).

Theorem `sep`: a private frame is mapped by exactly one (tenant, va); hence
`frameOwner` is well defined, and every uaccess-admitted access a tenant makes
through its own root to a private frame targets a frame it owns.

`newShared` no longer assumes a never-live frame: its precondition is exactly
`frame_spec::lemma_share`'s (`cnt(s.ptes, f) == 0`, `!refs.contains(f)`): the
frame is mapped by no PTE and is not yet shared. Rust enforces this because
promotion (`PhysFrame::into_shared`/`into_shm`) and private mapping
(`paging::map_4k`) both consume the exclusive owner token, so a live private
frame that some tenant maps is never promoted to shared.
-/

namespace FormLang.RustAddrSpace
open FormLang FormLang.RustGen

/-- Abstract address-space state: per tenant, va ↦ (frame, shared?). -/
structure AS where
  map : Nat → Nat → Option (Nat × Bool)
  live : Nat → Bool
  shared : Nat → Bool

inductive Step : AS → AS → Prop
  /-- FA-1 (`lemma_alloc`): fresh frame; map it privately at an empty va of `u`. -/
  | mapPriv (s : AS) (u va f : Nat) (hf : s.live f = false) (hv : s.map u va = none) :
      Step s { s with live := fun g => g == f || s.live g,
                      map := fun v w => if v = u ∧ w = va then some (f, false) else s.map v w }
  /-- Promote an unmapped, unshared frame (`lemma_share`: `cnt(ptes, f) == 0`). -/
  | newShared (s : AS) (f : Nat) (hm : ∀ v w b, s.map v w ≠ some (f, b))
      (hs : s.shared f = false) :
      Step s { s with live := fun g => g == f || s.live g, shared := fun g => g == f || s.shared g }
  /-- `FLAG_SHARED` leaf of a registered shared frame (`soft_bits_admitted`). -/
  | mapShared (s : AS) (u va f : Nat) (hf : s.shared f = true) (hv : s.map u va = none) :
      Step s { s with map := fun v w => if v = u ∧ w = va then some (f, true) else s.map v w }
  /-- Clear a leaf of `u` only (`lemma_cross_root`: other roots unchanged). -/
  | unmap (s : AS) (u va : Nat) :
      Step s { s with map := fun v w => if v = u ∧ w = va then none else s.map v w }
  /-- FA-3 (`lemma_free_private`, `quiescent`): free only an unmapped private frame. -/
  | free (s : AS) (f : Nat) (hq : ∀ v w b, s.map v w ≠ some (f, b)) (hs : s.shared f = false) :
      Step s { s with live := fun g => g != f && s.live g }

/-- Separation invariant. -/
def Inv (s : AS) : Prop :=
  (∀ u va f b, s.map u va = some (f, b) → s.live f = true) ∧
  (∀ u va f b, s.map u va = some (f, b) → b = s.shared f) ∧
  (∀ f, s.shared f = true → s.live f = true) ∧
  (∀ u va v w f, s.map u va = some (f, false) → s.map v w = some (f, false) → u = v ∧ va = w)

def init : AS := ⟨fun _ _ => none, fun _ => false, fun _ => false⟩

theorem inv_init : Inv init := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intros <;> simp_all [init]

theorem inv_step {s t : AS} (h : Inv s) (st : Step s t) : Inv t := by
  obtain ⟨hl, hb, hsl, hu⟩ := h
  cases st with
  | mapPriv u va f hf hv =>
    have hsf : s.shared f = false := by
      cases e : s.shared f
      · rfl
      · have := hsl f e; simp_all
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro v w g b hm; dsimp only at hm ⊢
      by_cases e : v = u ∧ w = va
      · simp [e] at hm; simp [hm.1]
      · simp [e] at hm; simp [hl _ _ _ _ hm]
    · intro v w g b hm; dsimp only at hm ⊢
      by_cases e : v = u ∧ w = va
      · simp [e] at hm; obtain ⟨rfl, rfl⟩ := hm; exact hsf.symm
      · simp [e] at hm; exact hb _ _ _ _ hm
    · intro g hg; dsimp only at hg ⊢; simp [hsl g hg]
    · intro a x v w g h1 h2; dsimp only at h1 h2
      by_cases e1 : a = u ∧ x = va <;> by_cases e2 : v = u ∧ w = va
      · exact ⟨e1.1.trans e2.1.symm, e1.2.trans e2.2.symm⟩
      · simp [e1] at h1; simp [e2] at h2; have := hl _ _ _ _ h2; simp_all
      · simp [e2] at h2; simp [e1] at h1; have := hl _ _ _ _ h1; simp_all
      · simp [e1] at h1; simp [e2] at h2; exact hu _ _ _ _ _ h1 h2
  | newShared f hm0 hs0 =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro v w g b hm; simp [hl _ _ _ _ hm]
    · intro v w g b hm; dsimp only
      have := hb _ _ _ _ hm
      by_cases e : g = f
      · subst e; exact absurd hm (hm0 _ _ _)
      · simp [e, this]
    · intro g hg; dsimp only at hg ⊢
      by_cases e : g = f
      · simp [e]
      · simp [e] at hg; simp [hsl g hg]
    · exact hu
  | mapShared u va f hf hv =>
    refine ⟨?_, ?_, hsl, ?_⟩
    · intro v w g b hm; dsimp only at hm
      by_cases e : v = u ∧ w = va
      · simp [e] at hm; rw [← hm.1]; exact hsl f hf
      · simp [e] at hm; exact hl _ _ _ _ hm
    · intro v w g b hm; dsimp only at hm
      by_cases e : v = u ∧ w = va
      · simp [e] at hm; obtain ⟨rfl, rfl⟩ := hm; exact hf.symm
      · simp [e] at hm; exact hb _ _ _ _ hm
    · intro a x v w g h1 h2; dsimp only at h1 h2
      by_cases e1 : a = u ∧ x = va
      · simp [e1] at h1
      · by_cases e2 : v = u ∧ w = va
        · simp [e2] at h2
        · simp [e1] at h1; simp [e2] at h2; exact hu _ _ _ _ _ h1 h2
  | unmap u va =>
    refine ⟨?_, ?_, hsl, ?_⟩
    · intro v w g b hm; dsimp only at hm
      by_cases e : v = u ∧ w = va
      · simp [e] at hm
      · simp [e] at hm; exact hl _ _ _ _ hm
    · intro v w g b hm; dsimp only at hm
      by_cases e : v = u ∧ w = va
      · simp [e] at hm
      · simp [e] at hm; exact hb _ _ _ _ hm
    · intro a x v w g h1 h2; dsimp only at h1 h2
      by_cases e1 : a = u ∧ x = va
      · simp [e1] at h1
      · by_cases e2 : v = u ∧ w = va
        · simp [e2] at h2
        · simp [e1] at h1; simp [e2] at h2; exact hu _ _ _ _ _ h1 h2
  | free f hq hs =>
    refine ⟨?_, hb, ?_, hu⟩
    · intro v w g b hm; dsimp only
      have : g ≠ f := by rintro rfl; exact hq _ _ _ hm
      simp [this, hl _ _ _ _ hm]
    · intro g hg; dsimp only
      have : g ≠ f := by rintro rfl; simp_all
      simp [this, hsl g hg]

/-- Reachable states (any interleaving of Rust-admitted page-table/frame ops). -/
inductive Reach : AS → Prop
  | init : Reach init
  | step {s t} : Reach s → Step s t → Reach t

theorem reach_inv {s : AS} (h : Reach s) : Inv s := by
  induction h with
  | init => exact inv_init
  | step _ st ih => exact inv_step ih st

/-- **Separation**: in every reachable state, a private frame is mapped by
exactly one tenant at one va; distinct tenants share only `shared` frames. -/
theorem sep {s : AS} (h : Reach s) {u v va w f : Nat} {b c : Bool}
    (h1 : s.map u va = some (f, b)) (h2 : s.map v w = some (f, c)) (huv : u ≠ v) :
    s.shared f = true ∧ b = true ∧ c = true := by
  obtain ⟨_, hb, _, hu⟩ := reach_inv h
  have eb := hb _ _ _ _ h1; have ec := hb _ _ _ _ h2
  cases e : s.shared f
  · rw [e] at eb ec; subst eb; subst ec; exact absurd (hu _ _ _ _ _ h1 h2).1 huv
  · simp_all

/-- Derived frame owner (no `glob`): the unique tenant privately mapping `f`. -/
noncomputable def frameOwner (s : AS) (f : Nat) : Nat :=
  open Classical in if h : ∃ u va, s.map u va = some (f, false) then Classical.choose h else 0

theorem frameOwner_eq {s : AS} (hr : Reach s) {u va f : Nat} (hm : s.map u va = some (f, false)) :
    frameOwner s f = u := by
  have hx : ∃ u va, s.map u va = some (f, false) := ⟨u, va, hm⟩
  unfold frameOwner; split
  case isFalse h => exact absurd hx h
  case isTrue h =>
  obtain ⟨va', hva'⟩ := Classical.choose_spec h
  exact ((reach_inv hr).2.2.2 _ _ _ _ _ hva' hm).1

/-- Access through tenant `u`'s own root (CR3 = `u`'s, rootset) at a user address
accepted by the extracted uaccess gate, landing on a private frame `f`. -/
def PAcc (s : AS) (u f : Nat) : Prop :=
  ∃ va len i, isValidUserRange va len = true ∧ i < len ∧ s.map u (va + i) = some (f, false)

theorem pacc_own {s : AS} (hr : Reach s) {u f : Nat} (h : PAcc s u f) : frameOwner s f = u := by
  obtain ⟨_, _, _, _, _, hm⟩ := h; exact frameOwner_eq hr hm

section Link
open FormLang.Tenancy FormLang.Tenancy.Link2
variable (n : Nat) (s : AS)

def UAdmP (u : Nat) : Prog VOp VSt → Prop
  | .op (.acc o) => PAcc s u o.addr
  | .op .cold => False
  | .skip => True
  | .seq p q => UAdmP u p ∧ UAdmP u q
  | .ite c p q => OwnC (frameOwner s) u c ∧ UAdmP u p ∧ UAdmP u q
  | .rep _ p => UAdmP u p

theorem uadmP_wq (hr : Reach s) {u : Nat} : ∀ q, UAdmP s u q → Wq (frameOwner s) u q
  | .op (.acc _), h => pacc_own hr h
  | .op .cold, h => h.elim
  | .skip, _ => trivial
  | .seq p q, h => ⟨uadmP_wq hr p h.1, uadmP_wq hr q h.2⟩
  | .ite _ p q, h => ⟨h.1, uadmP_wq hr p h.2.1, uadmP_wq hr q h.2.2⟩
  | .rep _ p, h => uadmP_wq hr p h

def OpAdmP : (kp n).Op Nat → Prop
  | .lin u l => PAcc s u l.addr
  | .side u q => UAdmP s u q
  | _ => True

/-- **WF from the paging/frame proofs**: physical addresses, owner derived from
the separation invariant (no `glob`). -/
theorem paging_wf (hr : Reach s) (t : List ((kp n).Op Nat)) (h : ∀ o ∈ t, OpAdmP n s o) :
    WF n (frameOwner s) t := by
  intro o ho
  have := h o ho
  cases o with
  | lin u l => exact pacc_own hr this
  | side u q => exact uadmP_wq s hr q this
  | _ => trivial

theorem rust_paging_refines (hr : Reach s) (u : Nat) (t : List ((kp n).Op Nat))
    (h : ∀ o ∈ t, OpAdmP n s o) (s0 : SetHw.S Nat) :
    hobs n (frameOwner s) u t (h0 s0) =
      view u (((kp n).Kernel Nat).run (t.map (liftOp n)) ((kp n).init (v0 s0))) :=
  hw_refines_kernel2 n (frameOwner s) u t (paging_wf n s hr t h) s0

end Link

/-- The step preconditions above are pinned to these exact Verus lemma
statements (reviewed). Any Rust edit to them breaks this proof. -/
theorem verus_facts_pinned : verusFacts = [
  ("frame_spec.rs::lemma_alloc", "fn lemma_alloc(s: FrameModel, f: u64) requires inv(s), s.free.contains(f), ensures inv(alloc(s, f)), !s.live.contains(f),"),
  ("frame_spec.rs::lemma_free_private", "fn lemma_free_private(s: FrameModel, f: u64) requires inv(s), s.live.contains(f), !s.refs.dom().contains(f), ensures inv(free_private(s, f)),"),
  ("frame_spec.rs::lemma_share", "fn lemma_share(s: FrameModel, f: u64) requires inv(s), s.live.contains(f), !s.refs.dom().contains(f), cnt(s.ptes, f) == 0, ensures inv(share(s, f)), share(s, f).refs[f] == 1,"),
  ("frame_spec.rs::lemma_mapped_private_not_shareable", "fn lemma_mapped_private_not_shareable(s: FrameModel, f: u64) requires inv(s), s.live.contains(f), !s.refs.dom().contains(f), cnt(s.ptes, f) > 0, ensures !(s.live.contains(f) && !s.refs.dom().contains(f) && cnt(s.ptes, f) == 0), !map_pte(s, f).refs.dom().contains(f), cnt(map_pte(s, f).ptes, f) > 0,"),
  ("pt_core.rs::lemma_cross_root", "fn lemma_cross_root<M: TableMemory>(o: M, f: M, a: u64, va: u64, kmax: int, b: u64) requires wf(o, b), path_effect(o, f, a, va, kmax), off_path(o, a, va, b), 0 <= kmax <= 3, ensures mmu_view_same(o, f, b), forall|v: u64| #[trigger] view(f, b, v) == view(o, b, v),"),
  ("pt_core.rs::soft_bits_admitted", "verus_spec(r => ensures r ==> soft & !(FLAG_SHARED | COW_SOFT) == 0, r == (soft & !(FLAG_SHARED | COW_SOFT) == 0 && (if soft & FLAG_SHARED != 0 { soft & (FLAG_COW | COW_GEN_MASK) == 0 && (flags & FLAG_WRITABLE == 0 || soft & FLAG_SHM != 0) } else { soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0 })), ))] pub const BODY { let shared = soft & FLAG_SHARED != 0; if soft & !(FLAG_SHARED | COW_SOFT) != 0 { return false; } if shared { soft & (FLAG_COW | COW_GEN_MASK) == 0 && (flags & FLAG_WRITABLE == 0 || soft & FLAG_SHM != 0) } else { soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0 } }")] := rfl

end FormLang.RustAddrSpace
