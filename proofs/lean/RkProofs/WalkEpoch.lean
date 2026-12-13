import Init

namespace WalkEpoch

def bump (s : Nat → Nat) (c : Nat) : Nat → Nat :=
  fun i => if i = c then s i + 1 else s i

/-- Every occurrence contributes one tick, including repeated invalidations. -/
theorem epoch_eq_count (s : Nat → Nat) (xs : List Nat) (i : Nat) :
    xs.foldl bump s i = s i + xs.count i := by
  induction xs generalizing s with
  | nil => simp
  | cons c xs ih =>
    rw [List.foldl_cons, ih, List.count_cons]
    by_cases h : i = c
    · subst c
      simp [bump, Nat.add_assoc, Nat.add_comm 1]
    · simp [bump, h, Ne.symm h]

theorem advanced_iff (s : Nat → Nat) (xs : List Nat) (i : Nat) :
    s i < xs.foldl bump s i ↔ i ∈ xs := by
  rw [epoch_eq_count, Nat.lt_add_right_iff_pos, List.count_pos_iff]

theorem advanced (s : Nat → Nat) (xs : List Nat) (i : Nat) (h : i ∈ xs) :
    s i < xs.foldl bump s i :=
  (advanced_iff s xs i).2 h

end WalkEpoch
