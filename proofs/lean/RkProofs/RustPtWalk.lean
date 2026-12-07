import RkProofs.RustPtWalkGen

/-! # pt_core walker = MMU spec, in Lean

Both sides are extracted from `crates/hal/src/pt_core.rs` by
`scripts/pt_walk_lean.py` (RustPtWalkGen.lean): the executable walker
(`walk_to_l1`, `leaf_entry_in`, index helpers) and the Verus spec it is
verified against (`tbl`, `view`, `sidx`, `leaf_va`). These theorems restate
the Verus `ensures` of `walk_to_l1` / `leaf_entry_in` in Lean, for every table
memory and without the `wf` precondition (the walker is a pure read).
Mutants in `scripts/verify-pt-walk-lean.sh` show the statements are not
vacuous. -/

namespace RkProofs.PtWalk
open Spec

theorem p4_index_sidx (va : UInt64) : p4_index va = sidx va 0 := by
  simp [p4_index, sidx]
theorem p3_index_sidx (va : UInt64) : p3_index va = sidx va 1 := by
  simp [p3_index, sidx]
theorem p2_index_sidx (va : UInt64) : p2_index va = sidx va 2 := by
  simp [p2_index, sidx]
theorem p1_index_sidx (va : UInt64) : p1_index va = sidx va 3 := by
  simp [p1_index, sidx]

theorem leaf_live_live (e : UInt64) : leaf_live e = live e := rfl

theorem canonical_aligned_leaf_va (va : UInt64) :
    (!is_canonical_address va || va &&& 4095 != 0) = !leaf_va va := by
  unfold is_canonical_address leaf_va
  simp only [bne]
  cases (va &&& 4095 == 0) <;> simp

/-- Unfold the spec walk to level 3 (three `next_table` steps). -/
theorem tbl3 (m : Mem) (root va : UInt64) :
    tbl m root va 3 =
      match next_table (m root (sidx va 0)) with
      | none => none
      | some t1 => match next_table (m t1 (sidx va 1)) with
        | none => none
        | some t2 => next_table (m t2 (sidx va 2)) := by
  rw [tbl, dite_eq_right (by decide)]
  rw [tbl, dite_eq_right (by decide)]
  rw [tbl, dite_eq_right (by decide)]
  rw [tbl, dite_eq_left rfl]
  simp only [Nat.reduceSub]
  cases next_table (m root (sidx va 0)) <;> simp only
  cases next_table _ <;> simp only

/-- Verus `walk_to_l1` ensures: `r == if leaf_va(va) { tbl(m, root, va, 3) } else { None }`. -/
theorem walk_to_l1_spec (m : Mem) (root va : UInt64) :
    walk_to_l1 m root va = if leaf_va va then tbl m root va 3 else none := by
  rw [tbl3]
  unfold walk_to_l1
  rw [canonical_aligned_leaf_va, p4_index_sidx, p3_index_sidx, p2_index_sidx]
  cases leaf_va va
  · simp
  · simp only [Bool.not_true, Bool.false_eq_true, next_table, bne, ↓reduceIte]
    generalize m root (sidx va 0) = e0
    by_cases h1 : (e0 &&& FLAG_PRESENT == 0) <;> by_cases h2 : (e0 &&& FLAG_HUGE == 0) <;> simp [h1, h2]
    generalize m (e0 &&& ADDR) (sidx va 1) = e1
    by_cases h3 : e1 &&& FLAG_PRESENT = 0 <;> by_cases h4 : e1 &&& FLAG_HUGE = 0 <;> simp [h3, h4]
    generalize m (e1 &&& ADDR) (sidx va 2) = e2
    by_cases h5 : e2 &&& FLAG_PRESENT = 0 <;> by_cases h6 : e2 &&& FLAG_HUGE = 0 <;> simp [h5, h6]

/-- Verus `leaf_entry_in` ensures: `r == if leaf_va(va) { view(m, root, va) } else { None }`. -/
theorem leaf_entry_in_spec (m : Mem) (root va : UInt64) :
    leaf_entry_in m root va = if leaf_va va then view m root va else none := by
  unfold leaf_entry_in view
  rw [walk_to_l1_spec, p1_index_sidx]
  cases leaf_va va
  · simp
  · simp only [ite_true]
    cases tbl m root va 3 <;> rfl

/-- Agreement at the four cells on one address's path suffices. All other
    table memory may differ. This is a pure read-footprint theorem, not a
    claim about concurrent updates or hardware TLB contents. -/
theorem leaf_entry_four_cell_frame (a b : Mem) (root va : UInt64)
    : let t3 := a root (p4_index va) &&& ADDR
      let t2 := a t3 (p3_index va) &&& ADDR
      let t1 := a t2 (p2_index va) &&& ADDR
      b root (p4_index va) = a root (p4_index va) →
      b t3 (p3_index va) = a t3 (p3_index va) →
      b t2 (p2_index va) = a t2 (p2_index va) →
      b t1 (p1_index va) = a t1 (p1_index va) →
      leaf_entry_in b root va = leaf_entry_in a root va := by
  dsimp only
  intro h4 h3 h2 h1
  simp only [leaf_entry_in, walk_to_l1, h4, h3, h2]
  generalize a root (p4_index va) = e4 at *
  generalize a (e4 &&& ADDR) (p3_index va) = e3 at *
  generalize a (e3 &&& ADDR) (p2_index va) = e2 at *
  cases (!is_canonical_address va || va &&& 4095 != 0) <;>
    cases (e4 &&& FLAG_PRESENT == 0 || e4 &&& FLAG_HUGE != 0) <;>
    cases (e3 &&& FLAG_PRESENT == 0 || e3 &&& FLAG_HUGE != 0) <;>
    cases (e2 &&& FLAG_PRESENT == 0 || e2 &&& FLAG_HUGE != 0) <;> simp [h1]

end RkProofs.PtWalk
