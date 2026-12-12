import Std

namespace LinkedAliases

-- Extraction of the expected inventory is external. Each half-open interval
-- retains every procedure identity. `none` is a distinct key, not a wildcard.
abbrev Key := (Nat × Nat) × Option Nat

/-- Consume one outstanding occurrence per reported key, rejecting leftovers. -/
def consume : List Key → List Key → Bool
  | [], pending => pending.isEmpty
  | k :: rest, pending =>
    if k ∈ pending then consume rest (pending.erase k) else false

theorem consume_iff_perm (reported pending : List Key) :
    consume reported pending = true ↔ reported.Perm pending := by
  induction reported generalizing pending with
  | nil => simp [consume]
  | cons k rest ih =>
    by_cases h : k ∈ pending
    · have splitKey := List.perm_cons_erase h
      rw [consume, ite_eq_left h, ih]
      exact ⟨fun p => (p.cons k).trans splitKey.symm,
             fun p => (List.perm_cons k).mp (p.trans splitKey)⟩
    · rw [consume, ite_eq_right h]
      exact ⟨by simp, fun p => (h (p.mem_iff.mp (by simp))).elim⟩

/-- Even identical byte coverage cannot compensate for a missing alias. -/
theorem exact_multiplicity {reported pending : List Key}
    (ok : consume reported pending = true) (k : Key) :
    reported.count k = pending.count k :=
  ((consume_iff_perm _ _).mp ok).count_eq k

private def a : Key := ((0, 8), some 1)
private def b : Key := ((0, 8), some 2)

example : consume [b, a, a] [a, b, a] = true := by decide
example : consume [a] [a, b] = false := by decide
example : consume [a, a] [a, b] = false := by decide
example : consume [a] [a, a] = false := by decide
example : consume [((0, 8), none)] [a] = false := by decide
example : consume [((0, 7), some 1)] [a] = false := by decide

end LinkedAliases
