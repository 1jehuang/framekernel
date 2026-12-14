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

namespace EnaAuxHistory

/-- The queue portion of retire_queues zips equal-sized arrays and calls
    revoke on TX then RX. No distinctness is needed for the permutation. -/
def paired (tx rx : List α) := (tx.zip rx).flatMap fun p => [p.1, p.2]

theorem paired_perm (tx rx : List α) (same : tx.length = rx.length) :
    (paired tx rx).Perm (tx ++ rx) := by
  induction tx generalizing rx with
  | nil => cases rx <;> simp_all [paired]
  | cons x xs ih =>
    cases rx with
    | nil => simp at same
    | cons y ys =>
      change (x :: y :: paired xs ys).Perm (x :: (xs ++ y :: ys))
      exact .cons x (((ih ys (by simpa using same)).cons y).trans List.perm_middle.symm)

/-- For one confirmed reset, after successful staging, every queue and
    populated auxiliary token reaches a callback exactly once. This models
    handle transfer only, not the per-frame revocation verdict. -/
theorem queue_transfer (tx rx rings aux : List α) (same : tx.length = rx.length)
    (unique : (tx ++ rx ++ rings ++ aux).Nodup) :
    let calls := aux ++ rings ++ paired tx rx
    calls.Perm (tx ++ rx ++ rings ++ aux) ∧ calls.Nodup := by
  have perm : (aux ++ rings ++ paired tx rx).Perm (tx ++ rx ++ rings ++ aux) := by
    rw [List.append_assoc]
    apply List.Perm.trans _ List.perm_append_comm
    apply List.Perm.append_left
    exact ((paired_perm tx rx same).append_left rings).trans List.perm_append_comm
  exact ⟨perm, perm.nodup_iff.mpr unique⟩

end EnaAuxHistory
