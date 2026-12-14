/- RootLifetime::adopt obtains the old NEXT before increment. Assume a single
linearized counter initialized at one, and no reset within this boot. Failed
adoptions stutter. PID and base-address equality do not establish identity. -/
namespace RootDrain

def cap : Nat := 2^64 - 1

def issue (n : Nat) : Option Nat := if 0 < n ∧ n < cap then some n else none

def advance (n : Nat) : Bool → Nat
  | false => n
  | true => if 0 < n ∧ n < cap then n + 1 else n

theorem monotone (n : Nat) (events : List Bool) : n ≤ events.foldl advance n := by
  induction events generalizing n with
  | nil => exact Nat.le_refl n
  | cons e es ih =>
    apply Nat.le_trans _ (ih (advance n e))
    cases e <;> simp [advance] <;> split <;> omega

def accepts (owner pid : Int) (epoch ticket : Nat) (draining : Bool) : Prop :=
  draining = true ∧ epoch ≠ 0 ∧ epoch < cap ∧ epoch = ticket ∧ owner = pid

theorem allocatable (owner pid : Int) (epoch ticket : Nat) (draining : Bool)
    (accepted : accepts owner pid epoch ticket draining) : issue epoch = some ticket := by
  obtain ⟨_, nz, bound, rfl, _⟩ := accepted
  simp [issue, Nat.pos_of_ne_zero nz, bound]

/-- Even a new drain for the same PID cannot consume an earlier ticket. -/
theorem stale (n old fresh : Nat) (pid : Int) (events : List Bool)
    (issued : issue n = some old)
    (later : issue (events.foldl advance (advance n true)) = some fresh) :
    ¬ accepts pid pid fresh old true := by
  have h := monotone (advance n true) events
  unfold issue at issued later
  split at issued <;> simp_all only [Option.some.injEq, reduceCtorEq]
  split at later <;> simp_all only [Option.some.injEq, reduceCtorEq]
  simp [advance, *] at h
  unfold accepts
  omega

theorem exhausted (events : List Bool) : issue (events.foldl advance cap) = none := by
  have h := monotone cap events
  simp [issue, Nat.not_lt.mpr h]
theorem idle_rejected (events : List Bool) : issue (events.foldl advance 0) = none := by
  induction events with
  | nil => simp [issue]
  | cons e es ih => cases e <;> simpa [advance] using ih

end RootDrain
