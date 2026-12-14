import RkProofs.EnaStage
import RkProofs.EnaAuxHistory

/- Serialized staging followed, only on success, by one acknowledged retirement.
   All revoke callbacks are assumed to return. Tokens denote allocation identities,
   not revocation verdicts or permission to reuse the underlying frames. -/
namespace EnaStageTransfer
open EnaStage EnaAuxHistory
variable {E T : Type}

/-- Recover the two N-slot arrays and the trailing rings from the actual receipt.
    Auxiliary handles are already populated in retirement order, not staged here. -/
def callbacks (n : Nat) (aux : List T) (r : Receipt E T) : List T :=
  match r.result with
  | .error _ => r.callbacks
  | .ok held =>
    let tail := held.drop n
    r.callbacks ++ aux ++ tail.drop n ++ paired (held.take n) (tail.take n)

theorem success_transfer (n : Nat) (empty : T) (tx rx rings aux : List T)
    (rest : List (Except E T)) (ht : tx.length = n) (hr : rx.length = n)
    (hg : rings.length = 8) (distinct : (tx ++ rx ++ rings ++ aux).Nodup) :
    let allocated := tx ++ rx ++ rings
    ∃ r, stage [] (List.replicate (n + n + 8) empty) (allocated.map Except.ok ++ rest) = some r ∧
      r.result = .ok allocated ∧ r.callbacks = [] ∧ r.remaining = rest ∧
      callbacks n aux r = aux ++ rings ++ paired tx rx ∧
      (callbacks n aux r).Perm (allocated ++ aux) ∧ (callbacks n aux r).Nodup := by
  intro allocated
  rw [success allocated _ _ rest (by simp [allocated, ht, hr, hg, Nat.add_assoc]), List.nil_append]
  refine ⟨_, rfl, rfl, rfl, rfl, ?_⟩
  have split (xs ys : List T) (h : xs.length = n) :
      (xs ++ ys).take n = xs ∧ (xs ++ ys).drop n = ys := by
    rw [← h]
    simp
  simp only [callbacks, List.nil_append, allocated, List.append_assoc,
    (split tx (rx ++ rings) ht).1, (split tx (rx ++ rings) ht).2,
    (split rx rings hr).1, (split rx rings hr).2]
  refine ⟨True.intro, ?_⟩
  simpa only [List.append_assoc] using queue_transfer tx rx rings aux (ht.trans hr.symm) distinct

/-- A first error anywhere in TX, RX or rings returns exactly the successful
    allocation prefix in order, without retiring auxiliary or unfilled slots. -/
theorem failure_transfer (n : Nat) (empty : T) (initialized aux : List T)
    (e : E) (rest : List (Except E T)) (short : initialized.length < n + n + 8)
    (distinct : initialized.Nodup) :
    ∃ r, stage [] (List.replicate (n + n + 8) empty)
        (initialized.map Except.ok ++ .error e :: rest) = some r ∧
      r.result = .error e ∧ r.remaining = rest ∧ callbacks n aux r = initialized ∧
      (callbacks n aux r).Nodup := by
  rw [rollback initialized _ _ e rest (by simpa using short), List.nil_append]
  exact ⟨_, rfl, rfl, rfl, rfl, distinct⟩

end EnaStageTransfer
