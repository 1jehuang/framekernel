import RkProofs.HandbackSafe
import RkProofs.HandbackDecode
import RkProofs.FormWrapperResult
import RkProofs.LeaseLifetime

namespace FormLang.Experiments.LeaseHandback
open FormLang.Sys FormLang.Isa FormLang.Backend.X64

/-- At the modeled wrapper's ret, RAX implements the scheduler decision.
The scheduler must supply one consistent occupied CPU slot. This does not
verify lock acquisition, linked placement, or a hardware decoder. -/
theorem nativeDecision (s : MSt) (t : XSt) (slot : Option (Nat × Nat))
    (present : slot = some (s.regs 2, s.regs 4))
    (sp : X86.KBASE + 48 ≤ t.r RSP)
    (regs : ∀ r q, homeO r = some q → t.r q = s.regs r)
    (words : ∀ r q, homeO r = some q → s.regs r < W)
    (mem : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8 * a - X86.KBASE) = s.mem a)
    (mw : ∀ a, Win (wEnv 0 t) a → s.mem a < W) :
    ∃ pc u n, XSteps body 0 t pc u n ∧ fetchX body pc = some .ret ∧
      (∀ q ∈ saved, u.r q = t.r q) ∧ u.r RSP = t.r RSP ∧
      u.r 0 = result s ∧
      (u.r 0 = 1 ↔ s.regs 1 ≠ 0 ∧ s.regs 0 = s.regs 1 ∧ slot = some (s.regs 3, s.regs 5)) ∧
      u.m.mem (t.r RSP - X86.KBASE) = t.m.mem (t.r RSP - X86.KBASE) ∧ u.df = t.df ∧
      (∀ a, Win (wEnv 0 t) a → u.m.mem (0 + 8*a - X86.KBASE) = t.m.mem (0 + 8*a - X86.KBASE)) ∧
      ∀ initial (events : List Bool), RootDrain.issue initial = some (s.regs 1) →
        RootDrain.issue (events.foldl RootDrain.advance (RootDrain.advance initial true)) =
          some (s.regs 0) → u.r 0 = 0 := by
  obtain ⟨_, run⟩ := safe (wEnv 0 t) s
  obtain ⟨_, u, steps, ret, preserved, rsp, returnWord, direction, rax, window⟩ :=
    wrapper_result lowered sp run regs words mem mw
  have eq : u.r 0 = result s := rax
  refine ⟨_, u, _, steps, ret, preserved, rsp, eq, ?_, returnWord, direction, ?_, ?_⟩
  · rw [eq]; exact accepts_iff s slot present
  · intro a ha
    exact (window a ha).trans (mem a ha).symm
  · intro initial events issued later
    exact eq.trans (RootDrain.delayed s initial events issued later)
end FormLang.Experiments.LeaseHandback
