import RkProofs.NvmeClaim
import RkProofs.NvmeDisable

/-! Compose the two manual projections for one controller during one boot.
The release outcomes are supplied, not derived from hardware. -/
namespace RkProofs.NvmeRetirement
open NvmeClaim NvmeDisable

abbrev Pages := List (Nat × Bool)

def action (n : Nat) (samples : List Status) (xs : Pages) : Op :=
  NvmeClaim.finish (decide (poll n samples = some .disabled)) (xs.map Prod.snd)

private theorem fold_ok (xs : Pages) (initial : Bool) :
    (xs.map Prod.snd).foldl (fun ok page => ok && page) initial =
      (initial && xs.all Prod.snd) := by
  induction xs generalizing initial with
  | nil => simp
  | cons x xs ih => simp [ih, Bool.and_assoc]

theorem action_exact (n : Nat) (samples : List Status) (xs : Pages) :
    action n samples xs = .drop ↔ (NvmeDisable.finish (poll n samples) xs).1 = true := by
  rw [claim_release_iff, ← success_iff]
  simp [action, NvmeClaim.finish, fold_ok, List.all_eq_true]

/-- An unconfirmed disable blocks reuse even when no pages were allocated.
Otherwise any retained address suffices. The suffix includes peer operations
and any number of retries of the same requester. -/
theorem quarantine (r : Requester) (before after : List Event)
    (live : before.foldl (step r) free = held) (n : Nat) (samples : List Status) (xs : Pages)
    (loss : poll n samples ≠ some .disabled ∨
      ∃ addr, addr ∈ (NvmeDisable.finish (poll n samples) xs).2) :
    (before ++ [(r, action n samples xs)] ++ after).foldl (step r) free = quarantined := by
  have blocked : action n samples xs ≠ .drop := by
    rw [Ne, action_exact, claim_release_iff, ← success_iff]
    rintro ⟨ack, all⟩
    rcases loss with no | ⟨addr, pin⟩
    · exact no ack
    · obtain ⟨ok, mem, bad⟩ := (retained_mem_iff n samples xs addr).mp pin
      have okTrue : ok = true := all _ mem
      simp [ack, okTrue] at bad
  have forget : action n samples xs = .forget := by
    unfold action NvmeClaim.finish at *
    split <;> simp_all
  rw [forget]
  exact irreversible r before after live

end RkProofs.NvmeRetirement
