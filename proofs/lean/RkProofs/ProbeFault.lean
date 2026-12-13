import Std

namespace ProbeFault

/-- Decoded VT-d record or expected access, with page already normalized. -/
structure Vtd where
  bdf : Nat
  page : Nat
  write : Bool

structure Amd where
  bdf : Nat
  code : Nat

/-- Count each matching record once, including repeated faults. -/
def count {α : Type} (hit : α → Bool) : List α → Nat
  | [] => 0
  | x :: xs => (if hit x then 1 else 0) + count hit xs

def vtdHit (q f : Vtd) : Bool :=
  f.bdf == q.bdf && f.page == q.page && f.write == q.write

def amdHit (target : Nat) (f : Amd) : Bool :=
  f.bdf == target && f.code == 2

private theorem exactCount {α : Type} (hit : α → Bool) (xs : List α) :
    count hit xs = (xs.filter hit).length := by
  induction xs with
  | nil => rfl
  | cons x xs ih => cases h : hit x <;> simp [count, ih, List.filter, h, Nat.add_comm]

theorem vtd_count (q : Vtd) (xs : List Vtd) :
    count (vtdHit q) xs = (xs.filter fun f =>
      decide (f.bdf = q.bdf ∧ f.page = q.page ∧ f.write = q.write)).length := by
  rw [exactCount]
  congr 2
  funext f
  apply Bool.eq_iff_iff.mpr
  simp [vtdHit, and_assoc]

theorem amd_count (target : Nat) (xs : List Amd) :
    count (amdHit target) xs = (xs.filter fun f =>
      decide (f.bdf = target ∧ f.code = 2)).length := by
  rw [exactCount]
  congr 2

theorem vtd_insert_nonmatch (q f : Vtd) (pre post : List Vtd)
    (h : f.bdf ≠ q.bdf ∨ f.page ≠ q.page ∨ f.write ≠ q.write) :
    count (vtdHit q) (pre ++ f :: post) = count (vtdHit q) (pre ++ post) := by
  rcases h with h | h | h <;> simp [vtd_count, h]

theorem amd_insert_nonmatch (target : Nat) (f : Amd) (pre post : List Amd)
    (h : f.bdf ≠ target ∨ f.code ≠ 2) :
    count (amdHit target) (pre ++ f :: post) = count (amdHit target) (pre ++ post) := by
  rcases h with h | h <;> simp [amd_count, h]

end ProbeFault
