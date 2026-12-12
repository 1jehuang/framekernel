import Std

/-!
Specification for polling after CC.EN, not a refinement proof of hal/nvme.rs.
Assume the enable write precedes ordered, coherent 32-bit volatile CSTS reads
from the same mapped controller. Each list element represents one such sample:
CFS takes priority even with RDY set, otherwise RDY means ready, else pending.
This requires checking CFS, not just masking RDY. No device progress, elapsed
wall time, DMA safety or MMIO ordering is proved here.
-/
namespace RkProofs.NvmeEnable

inductive Status where
  | pending | fatal | ready
  deriving DecidableEq

/-- `none` means the budget or supplied history ran out without a decision. -/
def poll : Nat → List Status → Option Status
  | 0, _ => none
  | _ + 1, [] => none
  | n + 1, .pending :: xs => poll n xs
  | _ + 1, .fatal :: _ => some .fatal
  | _ + 1, .ready :: _ => some .ready

theorem poll_eq_first (limit : Nat) (xs : List Status) :
    poll limit xs = (xs.take limit).find? (· != .pending) := by
  induction limit generalizing xs with
  | zero => simp [poll]
  | succ n ih =>
    cases xs with
    | nil => simp [poll]
    | cons s tail => cases s <;> simp [poll, ih]

theorem success_iff (limit : Nat) (xs : List Status) :
    poll limit xs = some .ready ↔
      (xs.take limit).find? (· != .pending) = some .ready := by
  rw [poll_eq_first]

/-- Even if the budget expired or ready occurred earlier, nothing after
this fatal sample can change the result. -/
theorem fatal_suffix_irrelevant (limit : Nat) (before left right : List Status) :
    poll limit (before ++ .fatal :: left) = poll limit (before ++ .fatal :: right) := by
  induction before generalizing limit with
  | nil => cases limit <;> rfl
  | cons s tail ih => cases limit <;> cases s <;> simp [poll, ih]

example : poll 2 [.pending, .ready, .fatal] = some .ready := rfl
example : poll 1 [.pending, .ready] = none := rfl
example : poll 3 [.pending, .fatal, .ready] = some .fatal := rfl

end RkProofs.NvmeEnable
