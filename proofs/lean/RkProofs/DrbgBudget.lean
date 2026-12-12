import Std

/-! Accounting model of kernel/src/rng.rs, not a proof of entropy or HMAC.
One step represents one successful 1..256 byte fill_with. Explicit fork/thaw
resets are outside the chain. Seeds count complete 48-byte seeds, not draws. -/
namespace RkProofs.DrbgBudget

structure Budget where
  keyed : Bool
  remaining : Nat
  seeds : Nat

/-- A missing seed includes failure after any partial sequence of draws. -/
def reset (b : Budget) (complete : Bool) : Budget :=
  if complete then ⟨true, 1048576, b.seeds + 1⟩ else ⟨false, 0, b.seeds⟩

theorem failure_invalidates (b : Budget) :
    (reset b false).keyed = false ∧ (reset b false).remaining = 0 ∧
    (reset b false).seeds = b.seeds := by
  simp [reset]

def success (b : Budget) : Budget :=
  let ready := if b.remaining = 0 then reset b true else b
  { ready with remaining := ready.remaining - 1 }

theorem seed_charge (b : Budget) :
    (success b).seeds = b.seeds + (if b.remaining = 0 then 1 else 0) := by
  by_cases h : b.remaining = 0 <;> simp [success, reset, h]

def run : Nat → Budget
  | 0 => ⟨false, 0, 0⟩
  | n + 1 => success (run n)

theorem conservation (calls : Nat) :
    calls + (run calls).remaining = 1048576 * (run calls).seeds := by
  induction calls with
  | zero => simp [run]
  | succ n ih =>
    rw [run]
    cases h : (run n).remaining with
    | zero =>
      rw [h, Nat.add_zero] at ih
      simp only [success, h, ite_true, reset, Nat.mul_add, Nat.mul_one]
      rw [Nat.add_assoc, ← ih]
    | succ r =>
      rw [h] at ih
      simp only [success, h, Nat.succ_ne_zero, ite_false, Nat.succ_sub_one]
      rw [Nat.succ_add, ← Nat.add_succ, ih]

end RkProofs.DrbgBudget
