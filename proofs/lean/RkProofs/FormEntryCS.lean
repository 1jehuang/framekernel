import FormLang.Sys.ByteMem

/-! ENTRY_CS identifies two tests of the original saved CS, not a later
    rewritten frame. The decoder, address calculation and restriction to
    rings 0 and 3 remain premises, not results of this memory lemma. -/
namespace RkProofs.FormEntryCS
open FormLang.Sys.ByteMem

theorem low_bits (m : Nat → Nat) (a : Nat) :
    rdLE 1 m a % 4 = rdLE 8 m a % 4 := by
  conv => lhs; rw [rdLE]
  conv => rhs; rw [rdLE]
  omega

theorem user_branch (m : Nat → Nat) (a : Nat)
    (rings : rdLE 8 m a % 4 = 0 ∨ rdLE 8 m a % 4 = 3) :
    rdLE 1 m a % 4 ≠ 0 ↔ rdLE 8 m a % 4 = 3 := by
  rw [low_bits]
  omega

end RkProofs.FormEntryCS
