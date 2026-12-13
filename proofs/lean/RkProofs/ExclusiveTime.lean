import Std

/-! Exclusive timing model. A call stays on one CPU. Durations are monotone
clock differences in ticks. Each exit is one serialized local counter update.
This models accounting arithmetic, not clock sampling or scheduler behavior. -/
namespace RkProofs.ExclusiveTime

abbrev Counters := Nat → Nat

/-- `saved` is the local cumulative counter sampled on entry. -/
def finish (s : Counters) (cpu saved elapsed : Nat) : Counters :=
  let charged := (s cpu + 18446744073709551616 - saved) % 18446744073709551616
  fun i => if i = cpu then (s cpu + (elapsed - charged)) % 18446744073709551616 else s i

theorem peer_unchanged (s : Counters) (cpu peer saved elapsed : Nat)
    (hne : peer ≠ cpu) : finish s cpu saved elapsed peer = s peer := by
  simp [finish, hne]

/-- A sequence of completed calls on `cpu`, indexed by the sum of their
inclusive durations. A call's children run sequentially within its budget.
Peer exits may occur anywhere and consume none of this CPU's budget. -/
inductive Runs (cpu : Nat) : Counters → Nat → Counters → Prop where
  | empty (s) : Runs cpu s 0 s
  | peer {s t total other saved elapsed} (prior : Runs cpu s total t)
      (hne : cpu ≠ other) : Runs cpu s total (finish t other saved elapsed)
  | call {s entry body total nested elapsed} (prior : Runs cpu s total entry)
      (children : Runs cpu entry nested body) (fits : nested ≤ elapsed) (bounded : elapsed < 18446744073709551616) :
      Runs cpu s (total + elapsed) (finish body cpu (entry cpu) elapsed)

/-- Only individual calls must fit in a TSC period. Cumulative counters
may wrap, including between the entry and exit of a nested call. -/
theorem runs_exact {cpu total : Nat} {s t : Counters} (run : Runs cpu s total t)
    (valid : s cpu < 18446744073709551616) :
    t cpu = (s cpu + total) % 18446744073709551616 := by
  induction run with
  | empty => simp [Nat.mod_eq_of_lt valid]
  | peer prior hne ih => rw [peer_unchanged _ _ _ _ _ hne, ih valid]
  | @call s entry body total nested elapsed prior children fits bounded ih₁ ih₂ =>
    have before := ih₁ valid
    have after := ih₂ (by omega)
    simp only [finish, ite_eq_left rfl]
    omega

theorem delta_eq_elapsed {cpu nested elapsed : Nat} {entry body : Counters}
    (children : Runs cpu entry nested body) (fits : nested ≤ elapsed)
    (bounded : elapsed < 18446744073709551616) (valid : entry cpu < 18446744073709551616) :
    (finish body cpu (entry cpu) elapsed cpu + 18446744073709551616 - entry cpu) %
        18446744073709551616 = elapsed := by
  have run := Runs.call (.empty entry) children fits bounded
  have exactTotal := runs_exact run valid
  omega

end RkProofs.ExclusiveTime
