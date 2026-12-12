import Std

/-!
Policy model for a single disable attempt with resources under quarantine.
Each input is one ordered CSTS observation. Checking RDY alone is insufficient.
This is not a Rust refinement proof or evidence of MMIO ordering, controller
progress, DMA quiescence or hardware safety.
-/
namespace RkProofs.NvmeDisable

inductive Status where
  | pending | fatal | disabled
  deriving DecidableEq

def classify (cfs rdy : Bool) : Status :=
  if cfs then .fatal else if rdy then .pending else .disabled

theorem cfs_dominates (rdy : Bool) : classify true rdy = .fatal := rfl

theorem disabled_iff (cfs rdy : Bool) :
    classify cfs rdy = .disabled ↔ cfs = false ∧ rdy = false := by
  cases cfs <;> cases rdy <;> decide

/-- Exhausting either the history or the read budget gives no decision. -/
def poll : Nat → List Status → Option Status
  | 0, _ => none
  | _ + 1, [] => none
  | n + 1, .pending :: xs => poll n xs
  | _ + 1, .fatal :: _ => some .fatal
  | _ + 1, .disabled :: _ => some .disabled

theorem poll_eq_first (limit : Nat) (xs : List Status) :
    poll limit xs = (xs.take limit).find? (· != .pending) := by
  induction limit generalizing xs with
  | zero => simp [poll]
  | succ n ih =>
    cases xs with
    | nil => simp [poll]
    | cons s tail => cases s <;> simp [poll, ih]

theorem success_iff (limit : Nat) (xs : List Status) :
    poll limit xs = some .disabled ↔
      (xs.take limit).find? (· != .pending) = some .disabled := by
  rw [poll_eq_first]

def retainQuarantine : Option Status → Bool
  | some .disabled => false
  | _ => true

/-- Once fatal is observed, even extending the budget to include a later
   disabled sample cannot release quarantine during this attempt. -/
theorem fatal_retains (limit : Nat) (xs more : List Status)
    (h : poll limit xs = some .fatal) (extra : Nat) :
    retainQuarantine (poll (limit + extra) (xs ++ more)) = true := by
  induction limit generalizing xs with
  | zero => simp [poll] at h
  | succ n ih =>
    rw [Nat.succ_add]
    cases xs with
    | nil => simp [poll] at h
    | cons s tail =>
      cases s with
      | pending => exact ih tail h
      | fatal => rfl
      | disabled => simp [poll] at h

example : poll 2 [.pending, .disabled, .fatal] = some .disabled := rfl
example : retainQuarantine (poll 1 [.pending, .disabled]) = true := rfl
example : retainQuarantine (poll 3 [.pending, classify true false, .disabled]) = true := rfl

end RkProofs.NvmeDisable
