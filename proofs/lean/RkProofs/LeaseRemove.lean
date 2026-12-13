import Std

namespace LeaseRemove

/-- Split the table at a valid selected slot: `pre ++ selected :: post`.
    If not already last, move the final tag into the hole. Reversal here
    models access to the tail, not the implementation's running time. -/
def swapRemove (pre post : List Nat) : List Nat :=
  match post.reverse with
  | [] => pre
  | last :: rest => pre ++ last :: rest.reverse

theorem count_balance (pre post : List Nat) (selected tag : Nat) :
    (pre ++ selected :: post).count tag =
      (swapRemove pre post).count tag + (if selected = tag then 1 else 0) := by
  have keep : (swapRemove pre post).count tag = pre.count tag + post.count tag := by
    unfold swapRemove
    rw [← List.count_reverse (l := post)]
    cases post.reverse <;> simp [List.count_append, List.count_cons]
  rw [keep, List.count_append, List.count_cons]
  simp [Nat.add_assoc]

theorem preserves_other (pre post : List Nat) (selected tag : Nat) (other : tag ≠ selected) :
    (swapRemove pre post).count tag = (pre ++ selected :: post).count tag := by
  simpa [Ne.symm other] using (count_balance pre post selected tag).symm

theorem removes_unique (pre post : List Nat) (selected : Nat)
    (unique : (pre ++ selected :: post).count selected = 1) :
    selected ∉ swapRemove pre post := by
  rw [count_balance, ite_eq_left rfl] at unique
  exact List.count_eq_zero.mp (by omega)

end LeaseRemove
