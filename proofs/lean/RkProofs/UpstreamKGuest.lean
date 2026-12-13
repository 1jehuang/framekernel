import FormLang.Sys.KGuest

/-!
Serverless admission policy for one wordcode invocation. Reserve fixed overhead
before assigning guest gas from the tenant's remaining ISA instruction quota.
The caller must serialize charges, provide a stable readable program span and
initialize the byte and gas registers. This models total Nat memory, not native
address safety, Rust enforcement, wall time or active-CPU billing.
-/
namespace RkProofs.UpstreamKGuest
open FormLang FormLang.Sys FormLang.Sys.KGuest FormLang.Isa

def invocationGas (used limit : Nat) : Nat := (limit - used - 12) / 19

private theorem exhausted (m : Nat → Nat) (a p n g : Nat) (over : g < n) :
    interpret m a p n g = none := by
  induction g generalizing a p n with
  | zero => cases n with
    | zero => omega
    | succ => rfl
  | succ g ih =>
    cases n with
    | zero => omega
    | succ n =>
      rw [interpret]
      cases step a (m p) with
      | none => rfl
      | some b => exact ih b (p+1) n (by omega)

/-- Even an invalid or overlong program stays within the tenant quota.
Exhaustion rejects rather than reporting success on a truncated prefix. -/
theorem invocation_bound (s : MSt) (used limit : Nat)
    (admit : used + 12 ≤ limit) (byte : s.regs 0 < 256)
    (meter : s.regs 3 = invocationGas used limit) :
    ∃ t c, Steps (compile (gen guest)) 0 s (compile (gen guest)).length t c ∧
      Contract s t c ∧ used + c.get .instr ≤ limit ∧
      (invocationGas used limit < s.regs 2 → t.regs 4 = 0 ∧ t.regs 5 = 0) := by
  obtain ⟨t, c, run, h⟩ := guest_isa s byte
  refine ⟨t, c, run, h, ?_, ?_⟩
  · have loads := h.loads
    have instr := h.instructions
    unfold invocationGas at meter
    omega
  · intro over
    rw [← meter] at over
    have out := h.output
    rw [exhausted _ _ _ _ _ over] at out
    exact ⟨out.status, out.result⟩

end RkProofs.UpstreamKGuest
