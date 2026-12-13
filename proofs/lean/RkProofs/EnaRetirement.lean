import RkProofs.EnaReset
import RkProofs.EnaAdmission

/-! One boot, distinct physical addresses in callback order. Pin and revoke
observations are indexed by frame. This assumes accurate observations and
no other writers to the admission bit, not physical DMA quiescence. -/
namespace EnaRetirement
open EnaReset EnaAdmission

abbrev Reads := List (Option Bool)

def retained (n : Nat) (start finish : Reads) (pages : List Nat)
    (pinned revoked : Nat → Bool) : List Nat :=
  if pollRaw true n start && pollRaw false n finish then
    pages.filter fun a => pinned a && !revoked a
  else pages

/-- The same boot claim blocks retries even if every frame was reclaimed.
The retained set is exact under either phase of reset loss or per-page loss. -/
theorem batch {gate m retries f} (history : History gate m retries f) (busy : m gate = 1)
    (n : Nat) (start finish : Reads) (pages : List Nat) (unique : pages.Nodup)
    (pinned revoked : Nat → Bool) :
    let keep := retained n start finish pages pinned revoked
    f gate = 1 ∧ retries = List.replicate retries.length false ∧ keep.Nodup ∧
    ∀ a, a ∈ keep ↔ a ∈ pages ∧
      (true ∉ (validPrefix start).take n ∨ false ∉ (validPrefix finish).take n ∨
       (pinned a = true ∧ revoked a = false)) := by
  have claim := EnaAdmission.exact history (.inr busy)
  have stuck : f gate = 1 ∧ retries = List.replicate retries.length false := by
    cases retries with
    | nil => exact ⟨claim.trans busy, rfl⟩
    | cons b bs =>
      unfold Verdict at claim
      exact ⟨claim.2.2, by rw [List.length_cons, List.replicate_succ, claim.1, busy, claim.2.1]; simp⟩
  refine ⟨stuck.1, stuck.2, ?_, ?_⟩
  · unfold retained
    split
    · exact unique.filter _
    · exact unique
  · intro a
    unfold retained
    split <;> rename_i h <;> rw [resetRaw_iff] at h
    · simp [h.1, h.2]
    · by_cases first : true ∈ (validPrefix start).take n
      · simp [show false ∉ (validPrefix finish).take n from fun last => h ⟨first, last⟩]
      · simp [first]

end EnaRetirement
