import RkProofs.RustPtGen
import RkProofs.RustAddrSpace

/-!
# The generated page-table walker refines `RustAddrSpace.Step` (cross-root)

`RustPtGen` is the statement-level extraction of the real
`crates/hal/src/pt_core.rs` walker (`walk_to_l1`, `leaf_entry_in`,
`next_or_alloc`, `unmap_4k_entry_in`, `map_4k_soft_in`), drift-checked by
`scripts/pt_lean.py --check`. Here we prove, about that code (not about a pinned
lemma statement), the Lean counterpart of Verus `pt_core::lemma_cross_root`:

* `unmap_cross_root` / `map_cross_root`: a map or unmap under root `a` leaves
  `leaf_entry_in` under every root `b` whose reachable tables are owned and
  disjoint from `a`'s (`Disj`, the `wf(b)` + `off_path` hypothesis) unchanged,
  for every `vaddr`. `map` holds for every leaf gate (`soft_bits_admitted`,
  `checked_leaf_4k` are parameters) and every allocator honouring the
  `alloc_table` contract (`PickOk`).
* `rust_unmap_refines` / `rust_map_refines`: hence the abstract address space
  read off the tables (`absAS`) evolves on every other tenant exactly as the
  `Step.unmap` / `Step.mapPriv` / `Step.mapShared` update says.
* The side-door capability `check` is characterised in `RustCheckSpec.lean`.

Not covered here: the updating tenant's own translations (the Verus
`path_effect` postcondition), and the u64 encoding (`Nat` mirror; exact for
u64 inputs since the walker only uses `&`, `|`, `>>`).
-/

namespace RkProofs.RustPtCross
open RkProofs.RustPtGen

/-- The table an upper-level entry links to (`pt_core::next_table`). -/
def nextT (e : Nat) : Option Nat :=
  if e &&& FLAG_PRESENT == 0 || e &&& FLAG_HUGE != 0 then none else some (e &&& ADDR)

/-- Tables the MMU can read under root `r`, with their level (0 = PML4 .. 3 = PT). -/
inductive Reach (m : Mem) (r : Nat) : Nat → Nat → Prop
  | root : Reach m r r 0
  | step {t k i n : Nat} : Reach m r t k → k < 3 → i < 512 → nextT (m.ent t i) = some n →
      Reach m r n (k + 1)

/-- `wf(b)` (reachable tables are owned) and `off_path` (none is reachable from `a`). -/
def Disj (m : Mem) (a b : Nat) : Prop :=
  ∀ t k, Reach m b t k → m.own t = true ∧ ∀ k', ¬ Reach m a t k'

/-- The `alloc_table` contract: a fresh, unowned, table-aligned frame. -/
def PickOk (m : Mem) : Prop := ∀ o t, m.pick o = some t → o t = false ∧ t &&& ADDR = t

theorem idx_lt (v s : Nat) : (v >>> s) &&& 511 < 512 :=
  Nat.lt_of_le_of_lt Nat.and_le_right (by decide)

theorem walk_eq (m : Mem) (r v : Nat) :
    walkToL1 m r v =
      if ! (isCanonical v) || v &&& 4095 != 0 then none else
      (nextT (m.ent r (p4Index v))).bind fun t1 =>
      (nextT (m.ent t1 (p3Index v))).bind fun t2 => nextT (m.ent t2 (p2Index v)) := by
  unfold walkToL1 nextT
  split
  · rfl
  · repeat' (first | rfl | (split <;> simp_all))

theorem walk_reach {m : Mem} {r v t : Nat} (h : walkToL1 m r v = some t) : Reach m r t 3 := by
  rw [walk_eq] at h
  split at h
  · cases h
  · cases h1 : nextT (m.ent r (p4Index v)) with
    | none => simp [h1] at h
    | some t1 =>
      cases h2 : nextT (m.ent t1 (p3Index v)) with
      | none => simp [h1, h2] at h
      | some t2 =>
        simp only [h1, h2, Option.bind_some] at h
        exact .step (.step (.step .root (by decide) (idx_lt _ _) h1) (by decide) (idx_lt _ _) h2)
          (by decide) (idx_lt _ _) h

/-- Entries of every table reachable from `b` are unchanged. -/
def Frame (m m' : Mem) (b : Nat) : Prop := ∀ t k, Reach m b t k → ∀ i, m'.ent t i = m.ent t i

theorem walk_frame {m m' : Mem} {b : Nat} (hF : Frame m m' b) (v : Nat) :
    walkToL1 m' b v = walkToL1 m b v := by
  rw [walk_eq, walk_eq]
  split
  · rfl
  · rw [hF _ _ .root]
    cases h1 : nextT (m.ent b (p4Index v)) with
    | none => rfl
    | some t1 =>
      have r1 : Reach m b t1 1 := .step .root (by decide) (idx_lt _ _) h1
      simp only [Option.bind_some]
      rw [hF _ _ r1]
      cases h2 : nextT (m.ent t1 (p3Index v)) with
      | none => rfl
      | some t2 =>
        have r2 : Reach m b t2 2 := .step r1 (by decide) (idx_lt _ _) h2
        simp only [Option.bind_some]
        rw [hF _ _ r2]

theorem leaf_frame {m m' : Mem} {b : Nat} (hF : Frame m m' b) (v : Nat) :
    leafEntryIn m' b v = leafEntryIn m b v := by
  unfold leafEntryIn
  rw [walk_frame hF]
  cases h : walkToL1 m b v with
  | none => rfl
  | some t => simp only [hF _ _ (walk_reach h)]

/-! ## unmap -/

theorem unmap_cross_root (m : Mem) (a b va : Nat) (hD : Disj m a b) :
    Frame m (unmap4kEntryIn m a va).2 b := by
  intro t k ht i
  unfold unmap4kEntryIn
  cases hw : walkToL1 m a va with
  | none => rfl
  | some T =>
    dsimp only
    split
    · rfl
    · have hne : t ≠ T := fun e => (hD t k ht).2 3 (e ▸ walk_reach hw)
      simp [wr, hne]

/-! ## map: invariant of the descent -/

/-- A table allocated by this update. -/
def New (m0 m : Mem) (t : Nat) : Prop := m0.own t = false ∧ m.own t = true

structure Inv (m0 m : Mem) (a : Nat) : Prop where
  mono : ∀ t, m0.own t = true → m.own t = true
  prot : ∀ t, m0.own t = true → (∀ k, ¬ Reach m0 a t k) → ∀ i, m.ent t i = m0.ent t i
  clos : ∀ t k i n, Reach m0 a t k → k < 3 → i < 512 → nextT (m.ent t i) = some n →
    Reach m0 a n (k + 1) ∨ New m0 m n
  fresh : ∀ t i n, New m0 m t → nextT (m.ent t i) = some n → New m0 m n
  pick : PickOk m

theorem inv_init (m : Mem) (a : Nat) (hp : PickOk m) : Inv m m a :=
  ⟨fun _ h => h, fun _ _ _ _ => rfl, fun _ _ _ _ ht hk hi hn => .inl (.step ht hk hi hn),
   fun _ _ _ h => by simp [New] at h, hp⟩

/-- Current table of the descent: on `a`'s old walk at level `j`, or fresh. -/
def Cur (m0 m : Mem) (a c j : Nat) : Prop := Reach m0 a c j ∨ New m0 m c

theorem cur_not_prot {m0 m : Mem} {a c j : Nat} (hc : Cur m0 m a c j)
    (ho : m0.own c = true) (hr : ∀ k, ¬ Reach m0 a c k) : False := by
  rcases hc with h | h
  · exact hr _ h
  · simp [New, ho] at h

/-- Writing a cell of the current table preserves `prot`/`mono`/`pick`. -/
theorem prot_wr {m0 m : Mem} {a c j i v : Nat} (hI : Inv m0 m a) (hc : Cur m0 m a c j) :
    ∀ t, m0.own t = true → (∀ k, ¬ Reach m0 a t k) → ∀ i', (wr m c i v).ent t i' = m0.ent t i' := by
  intro t ho hr i'
  have : t ≠ c := fun e => cur_not_prot hc (e ▸ ho) (e ▸ hr)
  simp [wr, this, hI.prot t ho hr i']

theorem wr_inv {m0 m : Mem} {a c j i v : Nat} (hI : Inv m0 m a) (hc : Cur m0 m a c j)
    (hv : nextT v = nextT (m.ent c i) ∨ ∃ f, nextT v = some f ∧ New m0 m f) :
    Inv m0 (wr m c i v) a := by
  refine ⟨hI.mono, prot_wr hI hc, ?_, ?_, ?_⟩
  · intro t k i' n ht hk hi hn
    simp only [wr] at hn
    show Reach m0 a n (k + 1) ∨ New m0 m n
    split at hn
    · next e =>
      obtain ⟨rfl, rfl⟩ := e
      rcases hv with hv | ⟨f, hf, hnew⟩
      · exact hI.clos _ _ _ _ ht hk hi (hv ▸ hn)
      · rw [hf] at hn; cases hn; exact .inr hnew
    · exact hI.clos _ _ _ _ ht hk hi hn
  · intro t i' n ht hn
    simp only [wr] at hn
    show New m0 m n
    split at hn
    · next e =>
      obtain ⟨rfl, rfl⟩ := e
      rcases hv with hv | ⟨f, hf, hnew⟩
      · exact hI.fresh _ _ _ ht (hv ▸ hn)
      · rw [hf] at hn; cases hn; exact hnew
    · exact hI.fresh _ _ _ ht hn
  · intro o t h; exact hI.pick o t h

theorem ub_bits {ub : Nat} (hub : ub &&& FLAG_USER = ub) :
    ub &&& FLAG_PRESENT = 0 ∧ ub &&& FLAG_HUGE = 0 ∧ ub &&& ADDR = 0 := by
  refine ⟨?_, ?_, ?_⟩ <;> rw [← hub, Nat.and_assoc] <;>
    (have : ∀ x : Nat, x &&& 0 = 0 := Nat.and_zero) <;> simp only [FLAG_USER, FLAG_PRESENT, FLAG_HUGE, ADDR] <;>
    rw [show (1 <<< 2 : Nat) &&& _ = 0 by decide, Nat.and_zero]

theorem nextT_or {e ub : Nat} (hub : ub &&& FLAG_USER = ub) : nextT (e ||| ub) = nextT e := by
  obtain ⟨h1, h2, h3⟩ := ub_bits hub
  simp only [nextT, Nat.and_or_distrib_right, h1, h2, h3, Nat.or_zero]

theorem nextT_fresh {f ub : Nat} (hf : f &&& ADDR = f) (hub : ub &&& FLAG_USER = ub) :
    nextT (f ||| FLAG_PRESENT ||| FLAG_WRITABLE ||| ub) = some f := by
  obtain ⟨h1, h2, h3⟩ := ub_bits hub
  have p : f &&& FLAG_PRESENT = 0 := by
    rw [← hf, Nat.and_assoc, show ADDR &&& FLAG_PRESENT = 0 by decide, Nat.and_zero]
  have hh : f &&& FLAG_HUGE = 0 := by
    rw [← hf, Nat.and_assoc, show ADDR &&& FLAG_HUGE = 0 by decide, Nat.and_zero]
  simp only [nextT, Nat.and_or_distrib_right, h1, h2, h3, p, hh, Nat.or_zero, hf,
    show FLAG_PRESENT &&& FLAG_PRESENT = 1 by decide, show FLAG_WRITABLE &&& FLAG_PRESENT = 0 by decide,
    show FLAG_PRESENT &&& FLAG_HUGE = 0 by decide, show FLAG_WRITABLE &&& FLAG_HUGE = 0 by decide,
    show FLAG_PRESENT &&& ADDR = 0 by decide, show FLAG_WRITABLE &&& ADDR = 0 by decide,
    Nat.zero_or]
  rfl

/-- One `next_or_alloc` step of the descent. -/
theorem noa_inv {m0 m : Mem} {a c j i ub : Nat} (hI : Inv m0 m a) (hc : Cur m0 m a c j)
    (hj : j < 3) (hi : i < 512) (hub : ub &&& FLAG_USER = ub) :
    Inv m0 (nextOrAlloc m c i ub).2 a ∧
      ∀ n, (nextOrAlloc m c i ub).1 = .ok n → Cur m0 (nextOrAlloc m c i ub).2 a n (j + 1) := by
  -- the link read from the current cell is on the old walk one level down, or fresh
  have hlink : ∀ n, nextT (m.ent c i) = some n → Reach m0 a n (j + 1) ∨ New m0 m n := by
    intro n hn
    rcases hc with h | h
    · exact hI.clos _ _ _ _ h hj hi hn
    · exact .inr (hI.fresh _ _ _ h hn)
  have present : ∀ e, e &&& FLAG_PRESENT != 0 → ¬ (e &&& FLAG_HUGE != 0) →
      nextT e = some (e &&& ADDR) := by
    intro e h1 h2; simp_all [nextT]
  unfold nextOrAlloc
  dsimp only
  split
  · next hp =>
    split
    · exact ⟨hI, by intro n h; cases h⟩
    · next hh =>
      have hn := present _ hp hh
      split
      · refine ⟨wr_inv hI hc (.inl (nextT_or hub)), ?_⟩
        intro n h; cases h
        rcases hlink _ hn with r | r
        · exact .inl r
        · exact .inr r
      · refine ⟨hI, ?_⟩
        intro n h; cases h; exact hlink _ hn
  · next hp =>
    unfold allocTable
    rcases hpk : m.pick m.own with _ | t
    · exact ⟨hI, by intro n h; cases h⟩
    · 
      have ⟨hfree, hal⟩ := hI.pick _ _ hpk
      have h0 : m0.own t = false := by
        cases e : m0.own t
        · rfl
        · simp [hI.mono t e] at hfree
      -- the allocation step itself
      let m1 : Mem := { m with own := fun t' => t' == t || m.own t',
                                ent := fun t' i => if t' = t then 0 else m.ent t' i }
      have hnew : New m0 m1 t := ⟨h0, by simp [m1]⟩
      have hc1 : Cur m0 m1 a c j := by
        rcases hc with h | h
        · exact .inl h
        · exact .inr ⟨h.1, by simp [m1, h.2]⟩
      have I1 : Inv m0 m1 a := by
        refine ⟨fun t' h => by simp [m1, hI.mono t' h], ?_, ?_, ?_, ?_⟩
        · intro t' ho hr i'
          have : t' ≠ t := by rintro rfl; simp [ho] at h0
          simp [m1, this, hI.prot t' ho hr i']
        · intro t' k i' n ht hk hi' hn
          have : t' ≠ t := by
            rintro rfl
            simp [m1, nextT] at hn
          simp only [m1, this, ite_false] at hn
          rcases hI.clos _ _ _ _ ht hk hi' hn with r | r
          · exact .inl r
          · exact .inr ⟨r.1, by simp [m1, r.2]⟩
        · intro t' i' n ht hn
          by_cases e : t' = t
          · subst e; simp [m1, nextT] at hn
          · simp only [m1, e, ite_false] at hn
            have ht' : New m0 m t' := ⟨ht.1, by simpa [m1, e] using ht.2⟩
            have := hI.fresh _ _ _ ht' hn
            exact ⟨this.1, by simp [m1, this.2]⟩
        · intro o t' h; exact hI.pick o t' h
      dsimp only
      refine ⟨wr_inv I1 hc1 (.inr ⟨t, nextT_fresh hal hub, hnew⟩), ?_⟩
      intro n h; cases h; exact .inr hnew

theorem flags_ub (flags : Nat) : (flags &&& FLAG_USER) &&& FLAG_USER = flags &&& FLAG_USER := by
  rw [Nat.and_assoc, Nat.and_self]

theorem map_prot (admit : Nat → Nat → Bool) (cl : Nat → Nat → Nat → Except String Nat)
    (m : Mem) (a va fr fl so : Nat) (hp : PickOk m) :
    ∀ t, m.own t = true → (∀ k, ¬ Reach m a t k) → ∀ i,
      (map4kSoftIn admit cl m a va fr fl so).2.ent t i = m.ent t i := by
  have I0 := inv_init m a hp
  have hub := flags_ub fl
  unfold map4kSoftIn
  split
  · intros; rfl
  · split
    · intros; rfl
    · dsimp only
      have s1 := noa_inv (j := 0) (i := p4Index va) I0 (.inl .root) (by decide) (idx_lt _ _) hub
      rcases h1 : nextOrAlloc m a (p4Index va) (fl &&& FLAG_USER) with ⟨r3, m1⟩
      rw [h1] at s1
      dsimp only
      cases r3 with
      | error e => exact s1.1.prot
      | ok p3 =>
        have c1 := s1.2 p3 rfl
        have s2 := noa_inv (i := p3Index va) s1.1 c1 (by decide) (idx_lt _ _) hub
        rcases h2 : nextOrAlloc m1 p3 (p3Index va) (fl &&& FLAG_USER) with ⟨r2, m2⟩
        rw [h2] at s2
        simp only [h2]
        cases r2 with
        | error e => exact s2.1.prot
        | ok p2 =>
          have c2 := s2.2 p2 rfl
          have s3 := noa_inv (i := p2Index va) s2.1 c2 (by decide) (idx_lt _ _) hub
          rcases h3 : nextOrAlloc m2 p2 (p2Index va) (fl &&& FLAG_USER) with ⟨r1, m3⟩
          rw [h3] at s3
          simp only [h3]
          cases r1 with
          | error e => exact s3.1.prot
          | ok p1 => exact prot_wr s3.1 (s3.2 p1 rfl)

theorem map_cross_root (admit : Nat → Nat → Bool) (cl : Nat → Nat → Nat → Except String Nat)
    (m : Mem) (a b va fr fl so : Nat) (hp : PickOk m) (hD : Disj m a b) :
    Frame m (map4kSoftIn admit cl m a va fr fl so).2 b :=
  fun t k ht i => map_prot admit cl m a va fr fl so hp t (hD t k ht).1 (hD t k ht).2 i

/-- **Cross-root non-interference of the real code** (`lemma_cross_root`):
every translation under a disjoint root is unchanged by an unmap. -/
theorem unmap_leaf_same (m : Mem) (a b va : Nat) (hD : Disj m a b) (w : Nat) :
    leafEntryIn (unmap4kEntryIn m a va).2 b w = leafEntryIn m b w :=
  leaf_frame (unmap_cross_root m a b va hD) w

/-- Same for a map (any leaf gate, any `alloc_table`-conforming allocator). -/
theorem map_leaf_same (admit : Nat → Nat → Bool) (cl : Nat → Nat → Nat → Except String Nat)
    (m : Mem) (a b va fr fl so : Nat) (hp : PickOk m) (hD : Disj m a b) (w : Nat) :
    leafEntryIn (map4kSoftIn admit cl m a va fr fl so).2 b w = leafEntryIn m b w :=
  leaf_frame (map_cross_root admit cl m a b va fr fl so hp hD) w

/-! ## Refinement of `RustAddrSpace.Step` on other tenants -/

open FormLang.RustAddrSpace in
/-- The abstract address space the tables denote: tenant `u` translates
through root `roots u`; a leaf maps its frame, shared iff `FLAG_SHARED`. -/
def absAS (m : Mem) (roots : Nat → Nat) (live shared : Nat → Bool) : AS :=
  ⟨fun u va => (leafEntryIn m (roots u) va).map fun e => (e &&& ADDR, e &&& FLAG_SHARED != 0),
   live, shared⟩

open FormLang.RustAddrSpace in
/-- Rust `unmap_4k_entry_in` under tenant `u`'s root changes the abstract map
of every other tenant exactly as `Step.unmap s u va` does (not at all). -/
theorem rust_unmap_refines (m : Mem) (roots : Nat → Nat) (live shared : Nat → Bool) (u va : Nat)
    (hD : ∀ v, v ≠ u → Disj m (roots u) (roots v)) (v w : Nat) (hv : v ≠ u) :
    (absAS (unmap4kEntryIn m (roots u) va).2 roots live shared).map v w =
      (if v = u ∧ w = va then none else (absAS m roots live shared).map v w) := by
  simp only [hv, false_and, ite_false, absAS, unmap_leaf_same m _ _ va (hD v hv) w]

open FormLang.RustAddrSpace in
/-- Rust `map_4k_soft_in` under tenant `u`'s root changes the abstract map of
every other tenant exactly as `Step.mapPriv` / `Step.mapShared` do (not at all). -/
theorem rust_map_refines (admit : Nat → Nat → Bool) (cl : Nat → Nat → Nat → Except String Nat)
    (m : Mem) (roots : Nat → Nat) (live shared : Nat → Bool) (u va fr fl so : Nat)
    (hp : PickOk m) (hD : ∀ v, v ≠ u → Disj m (roots u) (roots v)) (x : Nat × Bool)
    (v w : Nat) (hv : v ≠ u) :
    (absAS (map4kSoftIn admit cl m (roots u) va fr fl so).2 roots live shared).map v w =
      (if v = u ∧ w = va then some x else (absAS m roots live shared).map v w) := by
  simp only [hv, false_and, ite_false, absAS, map_leaf_same admit cl m _ _ va fr fl so hp (hD v hv) w]

end RkProofs.RustPtCross
