import RkProofs.LeaseLifetime
import RkProofs.LeaseMigration

namespace LeaseMigration
open FormLang.Isa FormLang.Experiments.LeaseHandback

/-- A sampled occupied slot and two PID matches at the second lookup.
The caller supplies a coherent sample, not independently racing registers. -/
def lookup (s : MSt) (dock parked : Bool) : Lookup :=
  ⟨decide (result s = 1), dock, parked⟩

theorem delayed_after_moves {α : Type} (image : α) (log : List (Target × α))
    (before after : List Lookup) (misses : ∀ r ∈ before, Miss r)
    (s : MSt) (initial : Nat) (events : List Bool) (dock parked : Bool)
    (issued : RootDrain.issue initial = some (s.regs 1))
    (later : RootDrain.issue (events.foldl RootDrain.advance (RootDrain.advance initial true)) =
      some (s.regs 0)) :
    (before ++ lookup s dock parked :: after).foldl step ⟨some image, log⟩ = ⟨none, log⟩ := by
  apply stale_ignored _ _ _ _ _ misses
  simp [lookup, RootDrain.delayed s initial events issued later]

theorem returned_after_moves {α : Type} (image : α) (log : List (Target × α))
    (before after : List Lookup) (misses : ∀ r ∈ before, Miss r)
    (s : MSt) (dock parked : Bool) (found : dock = true ∨ parked = true)
    (epoch : s.regs 1 ≠ 0) (same : s.regs 0 = s.regs 1)
    (pid : s.regs 2 = s.regs 3) (tid : s.regs 4 = s.regs 5) :
    (before ++ lookup s dock parked :: after).foldl step ⟨some image, log⟩ =
      ⟨none, ((if dock then .dock else .parked), image) :: log⟩ := by
  have ok := (accepts_iff s _ rfl).mpr ⟨epoch, same, by rw [pid, tid]⟩
  exact transfer_once image log before after (lookup s dock parked) misses
    (by simp [lookup, ok]) found
end LeaseMigration
