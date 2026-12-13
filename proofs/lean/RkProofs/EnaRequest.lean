import Std

/-! One ENA request stream. Each history entry represents an attempted issue
and its decoded reply, with `none` denoting a missing or undecodable reply. -/
namespace EnaRequest

abbrev State := Option Nat
abbrev Replies := List (Option Nat)

def initial : State := some 1

def next (cap i : Nat) (reply : Option Nat) : State :=
  if reply = some i ∧ i < cap then some (i + 1) else none

/-- Record issued IDs (including the last, possibly unanswered one) and final state. -/
def run (cap : Nat) : State → Replies → List Nat × State
  | s, [] => ([], s)
  | none, _ :: _ => ([], none)
  | some i, r :: rs =>
    if 1 ≤ i ∧ i ≤ cap then
      let tail := run cap (next cap i r) rs
      (i :: tail.1, tail.2)
    else ([], none)

@[simp] theorem retired (cap : Nat) (rs : Replies) :
    run cap none rs = ([], none) := by cases rs <;> rfl

theorem stop (cap i : Nat) (r : Option Nat) (rs : Replies)
    (valid : 1 ≤ i ∧ i ≤ cap) (failure : r ≠ some i ∨ cap ≤ i) :
    run cap (some i) (r :: rs) = ([i], none) := by
  have h : ¬ (r = some i ∧ i < cap) := by
    rintro ⟨eq, lt⟩
    exact failure.elim (· eq) (Nat.not_le_of_gt lt)
  simp [run, valid, next, h]

private theorem ordered (cap : Nat) (rs : Replies) (i : Nat) :
    let ids := (run cap (some i) rs).1
    ids.Pairwise (· < ·) ∧ ∀ j ∈ ids, i ≤ j ∧ 1 ≤ j ∧ j ≤ cap := by
  induction rs generalizing i with
  | nil => simp [run]
  | cons r rs ih =>
    by_cases valid : 1 ≤ i ∧ i ≤ cap
    · by_cases ok : r = some i ∧ i < cap
      · simp only [run, ite_eq_left valid, next, ite_eq_left ok, List.pairwise_cons]
        obtain ⟨sorted, bounds⟩ := ih (i + 1)
        refine ⟨⟨fun j hj => (bounds j hj).1, sorted⟩, ?_⟩
        intro j hj
        rcases List.mem_cons.mp hj with rfl | mem
        · exact ⟨Nat.le_refl _, valid⟩
        · exact ⟨Nat.le_of_lt (bounds j mem).1, (bounds j mem).2⟩
      · simp [run, next, ok, valid.1, valid.2]
    · simp only [run, valid]
      simp

theorem history (cap : Nat) (rs : Replies) :
    let ids := (run cap initial rs).1
    ids.Pairwise (· < ·) ∧ ids.Nodup ∧ ∀ j ∈ ids, 1 ≤ j ∧ j ≤ cap := by
  obtain ⟨sorted, bounds⟩ := ordered cap rs 1
  exact ⟨sorted, sorted.imp (fun h => Nat.ne_of_lt h), fun j hj => (bounds j hj).2⟩

end EnaRequest
