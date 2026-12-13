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

namespace LeaseMigration
open FormLang.Isa FormLang.Experiments.LeaseHandback

/-- Abstract process-side search after the two Form checks. The CPU is
    carried outside Form. This models selection, not the Rust swap_remove. -/
def selectRecord (records : List (Nat × Nat)) (cpu tid : Nat) :=
  records.find? (fun r => r.1 == cpu && r.2 == tid)

theorem selected_owner (life serial : MSt) (records : List (Nat × Nat))
    (cpu : Nat) (record : Nat × Nat)
    (live : result life = 1) (fresh : result serial = 1)
    (sameTid : serial.regs 5 = life.regs 5)
    (found : selectRecord records cpu (life.regs 5) = some record) :
    record = (cpu, life.regs 4) ∧ record = (cpu, serial.regs 4) ∧
    life.regs 0 = life.regs 1 ∧ serial.regs 0 = serial.regs 1 := by
  obtain ⟨_, hl, pl⟩ := (accepts_iff life _ rfl).mp live
  obtain ⟨_, hs, ps⟩ := (accepts_iff serial _ rfl).mp fresh
  have eq := List.find?_some found
  simp only [Bool.and_eq_true, beq_iff_eq] at eq
  simp only [Option.some.injEq, Prod.mk.injEq] at pl ps
  exact ⟨Prod.ext eq.1 (eq.2.trans pl.2.symm),
    Prod.ext eq.1 (eq.2.trans (sameTid.symm.trans ps.2.symm)), hl, hs⟩
end LeaseMigration
