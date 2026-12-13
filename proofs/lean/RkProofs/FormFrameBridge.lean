import FormLang.Sys.ByteMem
import FormLang.Sys.KScrub

/-! Compare the opt-in zero leaf model with invocation reset. Inputs use
word addresses, not raw SysV pointers. This does not verify the ABI shim. -/
namespace RkProofs.FormFrameBridge
open FormLang Isa Sys ByteMem KScrub

theorem same_bytes (b : BSt) (wf : WF b.mem) (words : b.regs 1 = 512) :
    ∃ t u, BEval frameZero8 b t (mk 2566 0 512 1025 0) ∧
      Eval (gen scrub) (wordOf b) u (scrubCost 512) ∧
      ∀ x, t.mem x = u.mem (x / 8) / 256 ^ (x % 8) % 256 := by
  obtain ⟨t, ht, bytes⟩ := frameZero8_spec b wf
  obtain ⟨u, hu, clear, _⟩ := scrub_spec (wordOf b)
  have len : (wordOf b).regs 1 = 512 := words
  rw [len] at hu clear
  refine ⟨t, u, ht, hu, ?_⟩
  intro x
  rw [bytes, clear]
  have base : (wordOf b).regs 0 = b.regs 0 := rfl
  split
  · rw [ite_eq_left (by omega)]
    simp
  · rw [ite_eq_right (by omega)]
    exact byte_of_wordView b.mem wf x

end RkProofs.FormFrameBridge
