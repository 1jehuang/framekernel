import Std

namespace WorkerRanks

-- Zero-based selection in an ascending array of all n validated samples.
-- The bridge checks the arithmetic expression, not sorting or provenance.
def index (p n : Nat) : Nat := (p * n + 99) / 100 - 1

theorem nearest (p n : Nat) (level : p = 50 ∨ p = 99) (pos : 0 < n) :
    index p n < n ∧ 100 * index p n < p * n ∧ p * n ≤ 100 * (index p n + 1) := by
  rcases level with rfl | rfl <;> unfold index <;> omega

-- If exactly the first `within` samples meet the inclusive latency limit,
-- the selected sample passes iff at least the requested fraction passes.
theorem inclusive (p n within : Nat) (level : p = 50 ∨ p = 99) (pos : 0 < n) :
    index p n < within ↔ p * n ≤ 100 * within := by
  have h := nearest p n level pos
  omega

theorem slow_budget (n slow : Nat) (pos : 0 < n) :
    index 99 n < n - slow ↔ slow ≤ n / 100 := by
  rw [inclusive 99 n _ (Or.inr rfl) pos]
  omega

end WorkerRanks
