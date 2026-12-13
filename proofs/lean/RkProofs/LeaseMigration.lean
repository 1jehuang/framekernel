import Std

namespace LeaseMigration

/-- Only the second lookup, after dropping SCHED and reacquiring dock then
SCHED. The first running-owner hint gives no guarantee about these samples.
`current` abstracts owns_completion, both locations are PID matches. -/
structure Lookup where
  current : Bool
  dock : Bool
  parked : Bool

inductive Target where
  | dock | parked

structure State (α : Type) where
  pending : Option α
  transfers : List (Target × α)

variable {α : Type}

/-- One completion attempt. Stale ends this attempt without touching the
recipient log. A missing target with live ownership must not retire the image. -/
def step (s : State α) (q : Lookup) : State α :=
  match s.pending with
  | none => s
  | some image =>
    if !q.current then { s with pending := none }
    else if q.dock then ⟨none, (.dock, image) :: s.transfers⟩
    else if q.parked then ⟨none, (.parked, image) :: s.transfers⟩
    else s

def Miss (q : Lookup) : Prop :=
  q.current = true ∧ q.dock = false ∧ q.parked = false

theorem retry_history (s : State α) (xs : List Lookup)
    (h : ∀ q ∈ xs, Miss q) : xs.foldl step s = s := by
  induction xs with
  | nil => rfl
  | cons q xs ih =>
    obtain ⟨hc, hd, hp⟩ := h q (by simp)
    have same : step s q = s := by
      cases e : s.pending <;> simp [step, e, hc, hd, hp]
    rw [List.foldl_cons, same]
    exact ih (fun r hr => h r (List.mem_cons_of_mem _ hr))

theorem retired (log : List (Target × α)) (xs : List Lookup) :
    xs.foldl step ⟨none, log⟩ = ⟨none, log⟩ := by
  induction xs with
  | nil => rfl
  | cons _ _ ih => exact ih

variable (image : α) (log : List (Target × α)) (before after : List Lookup)

theorem stale_ignored (q : Lookup) (misses : ∀ r ∈ before, Miss r)
    (stale : q.current = false) :
    (before ++ q :: after).foldl step ⟨some image, log⟩ = ⟨none, log⟩ := by
  rw [List.foldl_append, retry_history _ _ misses, List.foldl_cons]
  simp [step, stale, retired]

/-- Conditional progress, not a fairness assumption. Even an arbitrary suffix
of repeated successful lookups cannot transfer the same completion twice. -/
theorem transfer_once (q : Lookup) (misses : ∀ r ∈ before, Miss r)
    (live : q.current = true) (found : q.dock = true ∨ q.parked = true) :
    (before ++ q :: after).foldl step ⟨some image, log⟩ =
      ⟨none, ((if q.dock then .dock else .parked), image) :: log⟩ := by
  rw [List.foldl_append, retry_history _ _ misses, List.foldl_cons]
  cases hd : q.dock <;> simp [hd] at found <;> simp [step, live, hd, found, retired]

end LeaseMigration
