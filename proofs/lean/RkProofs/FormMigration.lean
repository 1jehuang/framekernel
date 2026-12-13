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

namespace LeaseMigration
open FormLang.Isa FormLang.Experiments.LeaseHandback

/-- With the vector split at the selected element, move the final element
    into its place, unless the selected element itself was last. -/
def survivors {α : Type} (pre post : List α) : List α :=
  match post.reverse with
  | [] => pre
  | last :: rest => pre ++ last :: rest.reverse

theorem conserve {α : Type} (pre post : List α) (chosen : α) :
    (pre ++ chosen :: post).Perm (chosen :: survivors pre post) := by
  apply List.perm_middle.trans
  apply List.Perm.cons
  unfold survivors
  have h := List.reverse_reverse post
  cases e : post.reverse with
  | nil => rw [e] at h; simp [← h]
  | cons last rest =>
    rw [e, List.reverse_cons] at h
    rw [← h]
    exact List.Perm.append_left pre List.perm_append_comm

/-- The split represents the index returned by position. Uniqueness is a
    caller premise. No Rust allocation, locking or payload semantics assumed. -/
theorem retire_once (life serial : MSt) (pre post : List (Nat × Nat))
    (cpu : Nat) (record : Nat × Nat)
    (live : result life = 1) (fresh : result serial = 1)
    (sameTid : serial.regs 5 = life.regs 5)
    (unique : (pre ++ record :: post).Nodup)
    (found : selectRecord (pre ++ record :: post) cpu (life.regs 5) = some record) :
    (pre ++ record :: post).Perm ((cpu, life.regs 4) :: survivors pre post) ∧
    (cpu, serial.regs 4) ∉ survivors pre post ∧ (survivors pre post).Nodup := by
  obtain ⟨l, s, _⟩ := selected_owner life serial _ cpu record live fresh sameTid found
  have p := conserve pre post record
  have nd := List.nodup_cons.mp (p.nodup_iff.mp unique)
  exact ⟨by rw [← l]; exact p, by rw [← s]; exact nd.1, nd.2⟩
end LeaseMigration

namespace LeaseMigration
open FormLang.Isa FormLang.Experiments.LeaseHandback

/-- Per-process serialized record histories. Failed admissions stutter;
    teardown clears all records. This does not model lock acquisition. -/
inductive Reachable : List (Nat × Nat) → Prop where
  | empty : Reachable []
  | lend {rs cpu tid} : Reachable rs →
      (∀ r ∈ rs, r.1 ≠ cpu ∧ r.2 ≠ tid) → Reachable (rs ++ [(cpu, tid)])
  | take {pre post r} : Reachable (pre ++ r :: post) → Reachable (survivors pre post)

theorem projection {rs} (h : Reachable rs) (f : Nat × Nat → Nat)
    (axis : f = Prod.fst ∨ f = Prod.snd) : (rs.map f).Nodup := by
  induction h with
  | empty => simp
  | @lend rs cpu tid _ guard ih =>
    rw [List.map_append, List.nodup_append]
    refine ⟨ih, by simp, ?_⟩
    intro a ha b hb
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp ha
    simp at hb
    subst b
    rcases axis with rfl | rfl
    · exact (guard r hr).1
    · exact (guard r hr).2
  | @take pre post r _ ih =>
    have nd := ((conserve pre post r).map f).nodup_iff.mp ih
    exact (List.nodup_cons.mp nd).2

theorem reachable_retire (life serial : MSt) (pre post : List (Nat × Nat))
    (cpu : Nat) (record : Nat × Nat)
    (live : result life = 1) (fresh : result serial = 1)
    (sameTid : serial.regs 5 = life.regs 5)
    (history : Reachable (pre ++ record :: post))
    (found : selectRecord (pre ++ record :: post) cpu (life.regs 5) = some record) :
    Reachable (survivors pre post) ∧ cpu ∉ (survivors pre post).map Prod.fst ∧
    serial.regs 4 ∉ (survivors pre post).map Prod.snd := by
  obtain ⟨_, s, _⟩ := selected_owner life serial _ cpu record live fresh sameTid found
  have perm := conserve pre post record
  have c := (perm.map Prod.fst).nodup_iff.mp (projection history _ (.inl rfl))
  have t := (perm.map Prod.snd).nodup_iff.mp (projection history _ (.inr rfl))
  rw [s] at c t
  exact ⟨.take history, (List.nodup_cons.mp c).1, (List.nodup_cons.mp t).1⟩
end LeaseMigration

namespace LeaseMigration
open FormLang.Isa FormLang.Experiments.LeaseHandback

/-- Projection onto blocked process keys under SCHED. Assumes enqueue
    removes precisely its key from the blocked set. No dispatch fairness. -/
def remaining (blocked : Nat → Bool) (owner : Nat) (dest : Target) (key : Nat) :=
  match dest with
  | .dock => blocked key
  | .parked => if key == owner then false else blocked key

theorem parked_wake {α : Type} (image : α) (log : List (Target × α))
    (before : List Lookup) (misses : ∀ r ∈ before, Miss r)
    (s : MSt) (live : result s = 1) (blocked : Nat → Bool) (key : Nat) :
    let final := (before ++ [lookup s false true]).foldl step ⟨some image, log⟩
    match final.transfers with
    | [] => False
    | (dest, _) :: _ => remaining blocked (s.regs 2) dest key =
        if key = s.regs 3 then false else blocked key := by
  obtain ⟨_, _, pairs⟩ := (accepts_iff s _ rfl).mp live
  simp only [Option.some.injEq, Prod.mk.injEq] at pairs
  have moved := transfer_once image log before [] (lookup s false true) misses
    (by simp [lookup, live]) (Or.inr rfl)
  dsimp only
  rw [moved]
  simp [lookup, remaining, pairs.1]
end LeaseMigration
