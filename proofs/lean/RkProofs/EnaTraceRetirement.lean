import RkProofs.EnaResetTrace
import RkProofs.EnaRetirement

/-! Derive the second poll's input from actual consumption in the model.
No caller-supplied phase boundary. Pin and revocation observations and
serialized boot claim histories have the same assumptions as `batch`. -/
namespace EnaTraceRetirement
open EnaResetTrace EnaReset EnaRetirement EnaAdmission

def witnessed (n : Nat) (xs : EnaResetTrace.Reads) : Prop :=
  ∃ (rest : EnaResetTrace.Reads) (a : Nat), a < n ∧ ∃ b < n,
    xs = List.replicate a (some false) ++ [some true] ++
      List.replicate b (some true) ++ [some false] ++ rest

theorem split_iff (n : Nat) (xs : EnaResetTrace.Reads) :
    (true ∈ (validPrefix xs).take n ∧
     false ∈ (validPrefix (phase true n xs).2).take n) ↔ witnessed n xs := by
  rw [← resetRaw_iff, Bool.and_eq_true, ← agrees, ← agrees]
  have receipts : witnessed n xs ↔ ∃ rest, reset n xs = ⟨[true, false], .matched, rest⟩ := by
    simp only [witnessed, exact_trace]
  rw [receipts]
  generalize first : phase true n xs = p
  obtain ⟨v, mid⟩ := p
  cases v <;> simp [reset, first]

theorem retention {gate m retries f} (history : History gate m retries f) (busy : m gate = 1)
    (n : Nat) (xs : EnaResetTrace.Reads) (pages : List Nat) (unique : pages.Nodup)
    (pinned revoked : Nat → Bool) :
    let keep := retained n xs (phase true n xs).2 pages pinned revoked
    f gate = 1 ∧ retries = List.replicate retries.length false ∧ keep.Nodup ∧
    ∀ a, a ∈ keep ↔ a ∈ pages ∧ (¬witnessed n xs ∨ (pinned a = true ∧ revoked a = false)) := by
  obtain ⟨stuck, refused, nodup, membership⟩ :=
    batch history busy n xs (phase true n xs).2 pages unique pinned revoked
  refine ⟨stuck, refused, nodup, fun a => ?_⟩
  rw [membership, ← split_iff]
  by_cases h : true ∈ (validPrefix xs).take n <;> simp [h]
end EnaTraceRetirement
