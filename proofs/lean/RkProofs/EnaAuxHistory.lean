import RkProofs.EnaReset

/- Model the ordered, populated handles of AuxPages::retire after probe
   resolution. A callback receives ownership, not permission to reuse memory.
   Assumes serialized calls, no refill, and returning callbacks. -/
namespace EnaAuxHistory
open EnaReset

structure Attempt where
  budget : Nat
  start : List (Option Bool)
  finish : List (Option Bool)

def confirmed (a : Attempt) : Prop :=
  true ∈ (validPrefix a.start).take a.budget ∧
  false ∈ (validPrefix a.finish).take a.budget

structure Ledger (α : Type) where
  held : List α
  sent : List α

def retire (s : Ledger α) (a : Attempt) : Ledger α :=
  if pollRaw true a.budget a.start && pollRaw false a.budget a.finish then
    ⟨[], s.sent ++ s.held⟩
  else s

/-- After any prefix, the first complete two-phase reset has transferred
    every token in order exactly once, or the original ledger is intact. -/
theorem history (s : Ledger α) (xs : List Attempt) :
    (∀ a ∈ xs, ¬confirmed a) ∧ xs.foldl retire s = s ∨
    (∃ a ∈ xs, confirmed a) ∧ xs.foldl retire s = ⟨[], s.sent ++ s.held⟩ := by
  induction xs generalizing s with
  | nil => exact .inl ⟨by simp, rfl⟩
  | cons a xs ih =>
    have ok : (pollRaw true a.budget a.start && pollRaw false a.budget a.finish) = true ↔
        confirmed a := resetRaw_iff _ _ _
    rw [List.foldl_cons]
    by_cases h : confirmed a
    · right
      refine ⟨⟨a, by simp, h⟩, ?_⟩
      rw [retire, ite_eq_left (ok.mpr h)]
      rcases ih ⟨[], s.sent ++ s.held⟩ with ⟨_, e⟩ | ⟨_, e⟩ <;> simpa using e
    · rw [retire, ite_eq_right (mt ok.mp h)]
      rcases ih s with ⟨none, e⟩ | ⟨⟨b, mem, yes⟩, e⟩
      · exact .inl ⟨by simpa only [List.forall_mem_cons] using And.intro h none, e⟩
      · exact .inr ⟨⟨b, List.mem_cons_of_mem _ mem, yes⟩, e⟩

end EnaAuxHistory
