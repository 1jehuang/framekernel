import Std

/-! Accounting model of kernel/src/rng.rs, not a proof of entropy or HMAC.
The initial chain counts successful nonempty fills only. Mixed histories also
track discarded credit on explicit resets. Seeds count complete 48-byte seeds. -/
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

inductive Event where
  | reseed (complete : Bool)
  | fill (len : Nat) (complete : Bool)

structure Ledger where
  budget : Budget
  generated : Nat
  discarded : Nat

/-- Follow one generator lineage. The draw outcome matters only on a reseed.
Empty success and oversized rejection are indistinguishable for accounting. -/
def step (s : Ledger) : Event → Ledger
  | .reseed complete =>
    ⟨reset s.budget complete, s.generated, s.discarded + s.budget.remaining⟩
  | .fill len complete =>
    if len > 256 ∨ s.budget.remaining > 1048576 ∨ len = 0 then s
    else if s.budget.remaining = 0 ∧ complete = false then
      { s with budget := reset s.budget false }
    else ⟨success s.budget, s.generated + 1, s.discarded⟩

theorem empty_unchanged (s : Ledger) (c : Bool) : step s (.fill 0 c) = s := by
  simp [step]

theorem oversized_unchanged (s : Ledger) (c : Bool) {n : Nat} (h : n > 256) :
    step s (.fill n c) = s := by
  simp [step, h]

/-- Positive credit guarantees the key needed by output.as_mut(). -/
def Valid (s : Ledger) : Prop :=
  s.budget.remaining ≤ 1048576 ∧
  (s.budget.remaining > 0 → s.budget.keyed = true) ∧
  s.generated + s.discarded + s.budget.remaining = 1048576 * s.budget.seeds

theorem step_valid (s : Ledger) (e : Event) (h : Valid s) : Valid (step s e) := by
  obtain ⟨bound, key, balance⟩ := h
  cases e with
  | reseed c =>
    cases c <;> simp [Valid, step, reset, Nat.mul_add] <;> omega
  | fill len c =>
    simp only [step]
    split
    · exact ⟨bound, key, balance⟩
    split
    · simp [Valid, reset] <;> omega
    · by_cases hz : s.budget.remaining = 0
      · simp only [Valid, success, hz, ite_true, reset, Nat.mul_succ]
        rw [hz, Nat.add_zero] at balance
        rw [← balance]
        -- Keep cancellation symbolic to avoid deep kernel reduction.
        have pos : 0 < 1048576 := by decide
        generalize 1048576 = k at pos ⊢
        exact ⟨by omega, fun _ => trivial, by omega⟩
      · simp [Valid, success, hz, key (by omega)] <;> omega

theorem mixed_conservation (events : List Event) :
    Valid (events.foldl step ⟨run 0, 0, 0⟩) := by
  suffices ∀ s, Valid s → Valid (events.foldl step s) from this _ (by simp [Valid, run])
  induction events with
  | nil => exact fun _ h => h
  | cons e _ ih => exact fun s h => ih _ (step_valid s e h)

/-- A complete draw on an empty or oversized request is not used. -/
def enables : Event → Prop
  | .reseed c => c = true
  | .fill n c => 0 < n ∧ n ≤ 256 ∧ c = true

/-- After key loss, the first usable complete seed is necessary and sufficient
for a change to the ledger. Later resets cannot erase that history. -/
theorem recovery_history (events : List Event) (s : Ledger)
    (off : s.budget.keyed = false) (empty : s.budget.remaining = 0) :
    events.foldl step s = s ↔ ∀ e ∈ events, ¬ enables e := by
  have mono (xs : List Event) (l : Ledger) :
      l.budget.seeds ≤ (xs.foldl step l).budget.seeds := by
    induction xs generalizing l with
    | nil => exact Nat.le_refl _
    | cons e xs ih =>
      apply Nat.le_trans _ (ih (step l e))
      cases e with
      | reseed c => cases c <;> simp [step, reset]
      | fill n c =>
        simp only [step]
        split
        · exact Nat.le_refl _
        split <;> simp [reset, seed_charge]
  induction events with
  | nil => simp
  | cons e xs ih =>
    rw [List.foldl_cons, List.forall_mem_cons]
    by_cases h : enables e
    · have more : (step s e).budget.seeds = s.budget.seeds + 1 := by
        cases e with
        | reseed c => simp [enables] at h; simp [step, h, reset]
        | fill n c =>
          obtain ⟨pos, bound, rfl⟩ := h
          simp [step, empty, Nat.ne_of_gt pos, Nat.not_lt.mpr bound, seed_charge]
      have ne : xs.foldl step (step s e) ≠ s := by
        intro eq
        have le := mono xs (step s e)
        rw [eq, more] at le
        omega
      simp [ne, h]
    · have same : step s e = s := by
        obtain ⟨⟨key, credit, seeds⟩, generated, discarded⟩ := s
        change key = false at off
        change credit = 0 at empty
        subst key credit
        cases e with
        | reseed c => cases c <;> simp [enables, step, reset] at h ⊢
        | fill n c =>
          simp only [enables] at h
          simp only [step]
          split
          · rfl
          · have hc : c = false := by cases c <;> simp_all <;> omega
            simp [hc, reset]
      simp [same, ih, h]

end RkProofs.DrbgBudget
