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

namespace LeaseRemove

/-- A serialized batch consumes only captured tags. No new loans or
    captures occur between these removals. -/
inductive Drain : Claims → List Nat → List Nat → Claims → List Nat → Prop where
  | done {c xs} : Drain c xs [] c xs
  | next {c pre post i batch d ys} : c i = .captured →
      Drain (change c i .free) (swapRemove pre post) batch d ys →
      Drain c (pre ++ i :: post) (i :: batch) d ys

theorem drain_effect {c xs batch d ys} (h : Reach c xs) (steps : Drain c xs batch d ys) :
    Reach d ys ∧ batch.Nodup ∧ (∀ i ∈ batch, c i = .captured) ∧
      ∀ j, d j = if j ∈ batch then .free else c j := by
  induction steps with
  | done => exact ⟨h, by simp, by simp, by simp⟩
  | @next c pre post i batch d ys cap _ ih =>
    obtain ⟨reach, nd, captured, effect⟩ := ih (.restore h (by simp [cap]))
    have fresh : i ∉ batch := by
      intro mem
      simpa [change] using captured i mem
    refine ⟨reach, List.nodup_cons.mpr ⟨fresh, nd⟩, ?_, ?_⟩
    · intro j mem
      rcases List.mem_cons.mp mem with rfl | tail
      · exact cap
      · have ne : i ≠ j := fun eq => fresh (eq ▸ tail)
        simpa [change, ne] using captured j tail
    · intro j
      by_cases eq : i = j
      · subst j; simp [effect, change]
      · simp [effect, change, eq, Ne.symm eq]

theorem drain_iff {c xs} (h : Reach c xs) (batch : List Nat) :
    (∃ d ys, Drain c xs batch d ys) ↔ batch.Nodup ∧ ∀ i ∈ batch, c i = .captured := by
  constructor
  · rintro ⟨d, ys, steps⟩
    obtain ⟨_, nd, cap, _⟩ := drain_effect h steps
    exact ⟨nd, cap⟩
  · induction batch generalizing c xs with
    | nil => exact fun _ => ⟨c, xs, .done⟩
    | cons i batch ih =>
      rintro ⟨nd, cap⟩
      obtain ⟨fresh, rest⟩ := List.nodup_cons.mp nd
      have head := cap i (by simp)
      obtain ⟨_, pre, post, rfl, reach⟩ := restorable (i := i) h (by simp [head])
      have tail : ∀ j ∈ batch, change c i .free j = .captured := by
        intro j mem
        have ne : i ≠ j := fun eq => fresh (eq ▸ mem)
        simpa [change, ne] using cap j (List.mem_cons_of_mem i mem)
      obtain ⟨d, ys, steps⟩ := ih reach ⟨rest, tail⟩
      exact ⟨d, ys, .next head steps⟩

end LeaseRemove

namespace LeaseRemove

/-- Exact multiset conservation, independent of the swap positions. -/
theorem drain_partition {c xs batch d ys} (steps : Drain c xs batch d ys) :
    xs.Perm (batch ++ ys) := by
  apply List.perm_iff_count.mpr
  intro j
  induction steps with
  | done => simp
  | @next c pre post i batch d ys cap _ ih =>
    rw [count_balance, ih]
    by_cases eq : i = j
    · subst j; simp
    · simp [eq]

/-- An empty residual table witnesses coverage, not merely successful
    processing of the submitted subset. A running peer also blocks it. -/
theorem drain_empty_iff {c xs batch d ys} (h : Reach c xs) (steps : Drain c xs batch d ys) :
    ys = [] ↔ ∀ j, c j ≠ .free → j ∈ batch := by
  obtain ⟨reach, _, _, effect⟩ := drain_effect h steps
  constructor
  · intro empty j live
    apply Classical.byContradiction
    intro missed
    have count := correspondence reach j
    simp [empty, effect, missed, live] at count
  · intro covers
    cases ys with
    | nil => rfl
    | cons j rest =>
      have gone : d j = .free := by
        by_cases live : c j = .free
        · simp [effect, live]
        · simp [effect, covers j live]
      have count := correspondence reach j
      simp [gone] at count

end LeaseRemove
