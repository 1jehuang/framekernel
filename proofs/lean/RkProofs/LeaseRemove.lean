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

namespace LeaseRemove

/-- One owner lifetime. Tags identify CPU/thread pairs injectively. Claims
    are independent of the saved-thread table: a handback can leave the
    runqueue and remain in a captured batch before restoration. Assume
    serialized owner transitions and no unmodelled edits to the table. -/
inductive Phase where
  | free | running | captured
  deriving DecidableEq

abbrev Claims := Nat → Phase

def change (c : Claims) (i : Nat) (p : Phase) : Claims :=
  fun j => if i = j then p else c j

inductive Reach : Claims → List Nat → Prop where
  | empty : Reach (fun _ => .free) []
  | lend {c xs i} : Reach c xs → c i = .free →
      Reach (change c i .running) (xs ++ [i])
  | capture {c xs i} : Reach c xs → c i = .running →
      Reach (change c i .captured) xs
  | restore {c pre post i} : Reach c (pre ++ i :: post) → c i ≠ .free →
      Reach (change c i .free) (swapRemove pre post)

theorem correspondence {c xs} (h : Reach c xs) (j : Nat) :
    xs.count j = if c j = .free then 0 else 1 := by
  induction h with
  | empty => simp
  | @lend c xs i _ free ih =>
    by_cases eq : i = j
    · subst j; simp [List.count_append, ih, free, change]
    · simp [List.count_append, eq, change, ih]
  | @capture c xs i _ live ih =>
    by_cases eq : i = j
    · subst j; simp [ih, live, change]
    · simp [change, eq, ih]
  | @restore c pre post i _ live ih =>
    by_cases eq : i = j
    · subst j
      rw [count_balance] at ih
      simp [live] at ih
      simp [change, ih]
    · rw [preserves_other pre post i j (Ne.symm eq)]
      simp [ih, change, eq]

/-- No table lookup premise: either form of outstanding claim suffices. -/
theorem restorable {c xs i} (h : Reach c xs) (live : c i ≠ .free) :
    xs.count i = 1 ∧ ∃ pre post, xs = pre ++ i :: post ∧
      Reach (change c i .free) (swapRemove pre post) := by
  have once : xs.count i = 1 := by simpa [live] using correspondence h i
  have mem : i ∈ xs := List.count_pos_iff.mp (by omega)
  obtain ⟨pre, post, rfl⟩ := List.append_of_mem mem
  exact ⟨once, pre, post, rfl, .restore h live⟩

end LeaseRemove
