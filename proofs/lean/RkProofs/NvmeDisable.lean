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

namespace RkProofs.NvmeDisable

/-- Each input is a distinct owned frame and its release verdict. Reset
    failure bypasses all callbacks. Hardware completion remains a premise. -/
def retire : List (Nat × Bool) → Bool × List Nat
  | [] => (true, [])
  | (addr, ok) :: tail =>
    let (complete, pins) := retire tail
    (ok && complete, if ok then pins else addr :: pins)

theorem exact_batch (xs : List (Nat × Bool)) :
    (retire xs).1 = xs.all Prod.snd ∧
    (retire xs).2 = (xs.filter (fun x => !x.2)).map Prod.fst := by
  induction xs with
  | nil => exact ⟨rfl, rfl⟩
  | cons x xs ih =>
    obtain ⟨a, b⟩ := x
    cases b <;> simp [retire, ih.1, ih.2]

def finish (status : Option Status) (xs : List (Nat × Bool)) : Bool × List Nat :=
  if retainQuarantine status then (false, xs.map Prod.fst) else retire xs

theorem claim_release_iff (n : Nat) (samples : List Status) (xs : List (Nat × Bool)) :
    (finish (poll n samples) xs).1 = true ↔
    (samples.take n).find? (· != .pending) = some .disabled ∧
    ∀ x ∈ xs, x.2 = true := by
  rw [← success_iff]
  cases poll n samples with
  | none => simp [finish, retainQuarantine]
  | some s => cases s <;> simp [finish, retainQuarantine, (exact_batch xs).1]

/-- Even with repeated addresses, one failed occurrence suffices to keep a pin. -/
theorem retained_mem_iff (n : Nat) (samples : List Status) (xs : List (Nat × Bool))
    (addr : Nat) :
    addr ∈ (finish (poll n samples) xs).2 ↔
      ∃ ok, (addr, ok) ∈ xs ∧ (poll n samples ≠ some .disabled ∨ ok = false) := by
  cases poll n samples with
  | none => simp [finish, retainQuarantine, List.mem_map, Prod.exists]
  | some s =>
    cases s <;> simp [finish, retainQuarantine, (exact_batch xs).2, List.mem_map,
      List.mem_filter, Prod.exists, and_assoc]

theorem retained_nodup (n : Nat) (samples : List Status) (xs : List (Nat × Bool))
    (distinct : (xs.map Prod.fst).Nodup) :
    (finish (poll n samples) xs).2.Nodup := by
  unfold finish
  split
  · exact distinct
  · rw [(exact_batch xs).2]
    exact distinct.sublist (List.filter_sublist.map Prod.fst)

end RkProofs.NvmeDisable
