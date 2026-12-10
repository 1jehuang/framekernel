import RkProofs.BiosLoopCode

/-! Composition on a single physical dword-addressed RAM, not a tuple of
independent arrays. Bounds below apply to either aligned dword of each slot. -/
namespace BiosTables
open BiosImage BiosLoopCode BiosPaging

inductive Region where | root | next | leaf | stack deriving DecidableEq

def Region.base (r : Region) (l : Layout) := match r with
  | .root => l.pml4 | .next => l.pdpt | .leaf => l.pds | .stack => l.stack

def Region.size : Region → Nat | .root => 512 | .next => 32768 | .leaf => 2048 | .stack => 32768

def region : Loop → Region | .root => .root | .fallback | .huge => .next | .large | .mark => .leaf

private theorem addr_nat (b i : Nat) (h : b + i*8 < 2^32) :
    (addr b (asW i)).toNat = b+i*8 := by
  change (b % 4294967296 + i % 4294967296 * 8 % 4294967296) % 4294967296 = _
  omega

theorem separate (l : Layout) (ok : layoutOK l) (r t : Region) (hne : r ≠ t)
    (i j u v : Nat) (hi : i < r.size) (hj : j < t.size) (hu : u ≤ 4) (hv : v ≤ 4) :
    addr (r.base l+u) (asW i) ≠ addr (t.base l+v) (asW j) := by
  simp only [layoutOK, Bool.and_eq_true_iff, decide_eq_true_eq] at ok
  intro eq
  have h := congrArg BitVec.toNat eq
  have bound (r : Region) (i d : Nat) (hi : i < r.size) (hd : d ≤ 4) :
      r.base l + d + i*8 < 2^32 := by
    cases r <;> simp only [Region.base, Region.size] at * <;> omega
  rw [addr_nat _ _ (bound _ _ _ hi hu), addr_nat _ _ (bound _ _ _ hj hv)] at h
  cases r <;> cases t <;> simp_all only [Region.base, Region.size, ne_eq, not_true_eq_false] <;> omega

theorem slot_frame (l : Layout) (ok : layoutOK l) (r t : Region) (ht : t ≠ r)
    (i j : Nat) (hi : i < r.size) (hj : j < t.size) (w : Write) (m : Memory) :
    slot (t.base l) (w.apply (r.base l) i m) j = slot (t.base l) m j := by
  have sep := separate l ok t r ht j i
  have a := sep 0 0 hj hi (by decide) (by decide)
  have b := sep 4 0 hj hi (by decide) (by decide)
  have c := sep 0 4 hj hi (by decide) (by decide)
  have d := sep 4 4 hj hi (by decide) (by decide)
  simp only [Nat.add_zero] at a b c
  cases w <;> simp [slot, Write.apply, put, a,b,c,d]

def phase (k : Loop) (l : Layout) (s : Cpu) (m : Memory) :=
  countMem (k.advance l s) (k.params l).2.2.1 m k.count

def markHuge (l : Layout) (s : Cpu) (m : Memory) :=
  (exec (hugeMark l) {s with pc := 110, mem := m}).mem

attribute [local irreducible] Loop.advance countMem

set_option maxRecDepth 10000 in
theorem phase_frame (k : Loop) (l : Layout) (ok : layoutOK l) (s : Cpu) (m : Memory)
    (t : Region) (ht : t ≠ region k) (j : Nat) (hj : j < t.size) :
    slot (t.base l) (phase k l s m) j = slot (t.base l) m j := by
  have base : (k.params l).1 = (region k).base l := by cases k <;> rfl
  have endBound : (k.params l).2.2.1 + k.count ≤ (region k).size := by cases k <;> dsimp [Loop.params, Loop.count, region, Region.size] <;> decide
  have aux (n : Nat) (hn : n ≤ k.count) :
      slot (t.base l) (countMem (k.advance l s) (k.params l).2.2.1 m n) j = slot (t.base l) m j := by
    induction n with
    | zero => rw [countMem]
    | succ n ih =>
      rw [countMem, body_write, base, slot_frame l ok (region k) t ht _ j (by omega) hj]
      exact ih (by omega)
  exact aux k.count (Nat.le_refl _)

private theorem mark_write (l : Layout) (s : Cpu) (m : Memory) : markHuge l s m =
    (Write.low (mmio (slot l.pdpt m 3)).1).apply l.pdpt 3 m := by
  have h := (huge_mmio_step l {s with mem := m}).2
  have eq : asW (l.pdpt + 3*8) = addr l.pdpt (asW 3) := (BitVec.ofNat_add_ofNat _ _).symm
  simpa only [markHuge, eq, Write.apply, slot, mmio] using h

theorem mark_frame (l : Layout) (ok : layoutOK l) (s : Cpu) (m : Memory)
    (t : Region) (ht : t ≠ .next) (j : Nat) (hj : j < t.size) :
    slot (t.base l) (markHuge l s m) j = slot (t.base l) m j := by
  rw [mark_write]; exact slot_frame l ok .next t ht 3 j (by decide) hj _ _

theorem phase_post (k : Loop) (l : Layout) (s : Cpu) (m : Memory) (j : Nat) (hj : j < 2^29) :
    let b := (k.params l).1
    let f := (k.params l).2.2.1
    slot b (phase k l s m) j = if f ≤ j ∧ j < f + k.count then
      (k.write l j (slot b m j)).entry (slot b m j) else slot b m j := by
  have h := counted_body_refines k l s m j hj
  cases k <;> exact h.trans (run_result _ _ _ _ _)

theorem mark_post (l : Layout) (s : Cpu) (m : Memory) (j : Nat) (hj : j < 2^29) :
    slot l.pdpt (markHuge l s m) j = if j = 3 then mmio (slot l.pdpt m j) else slot l.pdpt m j := by
  rw [mark_write, slot_apply _ _ _ _ _ (by decide) hj]; split <;> simp_all [Write.entry, mmio]

def ZeroTables (l : Layout) (m : Memory) : Prop := ∀ r : Region, r ≠ .stack →
  ∀ j, j < r.size → slot (r.base l) m j = (0,0)

structure RootReady (l : Layout) (m : Memory) : Prop where
  root : ∀ j, j < 512 → slot l.pml4 m j = BiosPaging.root (asW l.pdpt) j
  next : ∀ j, j < 32768 → slot l.pdpt m j = (0,0)
  leaf : ∀ j, j < 2048 → slot l.pds m j = (0,0)

theorem root_ready (l : Layout) (ok : layoutOK l) (s : Cpu) (m : Memory) (z : ZeroTables l m) :
    RootReady l (phase .root l s m) := by
  constructor
  · intro j hj
    have zero : slot l.pml4 m j = (0,0) := z .root (by decide) j hj
    have h := phase_post .root l s m j (by omega)
    simpa only [Loop.params, Loop.count, Loop.write, Write.entry, Nat.zero_le, true_and, Nat.zero_add,
      zero, root_post] using h
  · intro j hj
    exact (phase_frame .root l ok s m .next (by decide) j hj).trans (z .next (by decide) j hj)
  · intro j hj
    exact (phase_frame .root l ok s m .leaf (by decide) j hj).trans (z .leaf (by decide) j hj)

def hugeMem (l : Layout) (s u : Cpu) (m : Memory) := markHuge l u (phase .huge l s m)
def fallbackMem (l : Layout) (s t u : Cpu) (m : Memory) :=
  phase .mark l u (phase .large l t (phase .fallback l s m))

theorem huge_final (l : Layout) (ok : layoutOK l) (s u : Cpu) (m : Memory) (ready : RootReady l m) :
    let out := hugeMem l s u m
    (∀ j, j < 512 → slot l.pml4 out j = BiosPaging.root (asW l.pdpt) j) ∧
    (∀ j, j < 32768 → slot l.pdpt out j = hugeTable j) := by
  constructor
  · intro j hj
    exact (mark_frame l ok u _ .root (by decide) j hj).trans <|
      (phase_frame .huge l ok s m .root (by decide) j hj).trans (ready.root j hj)
  · intro j hj
    have h := phase_post .huge l s m j (by omega)
    change slot l.pdpt _ j = (if 0 ≤ j ∧ j < 0+32768 then huge (asW j) else _) at h
    simp only [Nat.zero_le, Nat.zero_add, hj, and_self, ite_true] at h
    rw [hugeMem, mark_post _ _ _ _ (by omega), huge_post _ hj, h]

theorem fallback_final (l : Layout) (ok : layoutOK l) (s t u : Cpu) (m : Memory) (ready : RootReady l m) :
    let out := fallbackMem l s t u m
    (∀ j, j < 512 → slot l.pml4 out j = BiosPaging.root (asW l.pdpt) j) ∧
    (∀ j, j < 32768 → slot l.pdpt out j = fallbackNext (asW l.pds) j) ∧
    (∀ j, j < 2048 → slot l.pds out j = largeTable j) := by
  refine ⟨?_,?_,?_⟩
  · intro j hj
    exact (phase_frame .mark l ok u _ .root (by decide) j hj).trans <|
      (phase_frame .large l ok t _ .root (by decide) j hj).trans <|
      (phase_frame .fallback l ok s m .root (by decide) j hj).trans (ready.root j hj)
  · intro j hj
    apply (phase_frame .mark l ok u _ .next (by decide) j hj).trans
    apply (phase_frame .large l ok t _ .next (by decide) j hj).trans
    change slot l.pdpt (phase .fallback l s m) j = _
    have h := phase_post .fallback l s m j (by omega)
    simpa only [Loop.params, Loop.count, Loop.write, Write.entry, Nat.zero_le, true_and, Nat.zero_add,
      ready.next j hj, fallback_next_post] using h
  · intro j hj
    have h := phase_post .large l t (phase .fallback l s m) j (by omega)
    change slot l.pds _ j = (if 0 ≤ j ∧ j < 0+2048 then large (asW j) else _) at h
    simp only [Nat.zero_le, Nat.zero_add, hj, and_self, ite_true] at h
    have k := phase_post .mark l u (phase .large l t (phase .fallback l s m)) j (by omega)
    simpa only [Loop.params, Loop.count, Loop.write, Write.entry, h, mmio, Nat.reduceAdd, hj,
      and_true, large_post j hj, fallbackMem] using k

/-- The two CPUID save/restore pushes may leave values on the bootstrap stack,
but those dword cells are disjoint from every allocated paging entry. -/
theorem after_pushes (l : Layout) (ok : layoutOK l) (m n : Memory) (ready : RootReady l m)
    (frame : ∀ k, k ≠ asW l.top-4 → k ≠ asW l.top-8 → n k = m k) : RootReady l n := by
  have top : l.top = l.stack+262144 := by
    simp only [layoutOK, Bool.and_eq_true_iff, decide_eq_true_eq] at ok; omega
  have lo : asW l.top-8 = addr (l.stack+0) (asW 32767) := by
    rw [top]; simp only [addr, asW, Nat.add_zero]
    rw [← BitVec.ofNat_add_ofNat, BitVec.sub_eq_add_neg, BitVec.add_assoc]; rfl
  have hi : asW l.top-4 = addr (l.stack+4) (asW 32767) := by
    rw [top]; simp only [addr, asW]; rw [← BitVec.ofNat_add_ofNat, ← BitVec.ofNat_add_ofNat,
      BitVec.sub_eq_add_neg, BitVec.add_assoc, BitVec.add_assoc]; rfl
  have eq (r : Region) (hr : r ≠ .stack) (j : Nat) (hj : j < r.size) :
      slot (r.base l) n j = slot (r.base l) m j := by
    have same (d : Nat) (hd : d ≤ 4) : n (addr (r.base l + d) (asW j)) = m (addr (r.base l + d) (asW j)) := by
      apply frame <;> first | rw [hi] | rw [lo]
      · exact separate l ok r .stack hr j 32767 d 4 hj (by decide) hd (by decide)
      · exact separate l ok r .stack hr j 32767 d 0 hj (by decide) hd (by decide)
    exact Prod.ext (same 0 (by decide)) (same 4 (by decide))
  exact ⟨fun j h => (eq .root (by decide) j h).trans (ready.root j h),
    fun j h => (eq .next (by decide) j h).trans (ready.next j h),
    fun j h => (eq .leaf (by decide) j h).trans (ready.leaf j h)⟩

end BiosTables
