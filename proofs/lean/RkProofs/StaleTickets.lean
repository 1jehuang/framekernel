/- Projection of paging::stale_tick_from. Assume a single linearization order
   of AtomicU64::try_update calls, returning the observed OLD value on both
   success and failure. A failed next_generation leaves the counter unchanged.
   An index counts all preceding calls, regardless of root, CPU or operation.
   This does not prove atomic semantics, hardware flushes or frame ownership. -/
namespace StaleTickets

def cap : Nat := 18446744073709551615

def tick (old : Nat) := if old = cap then old else old + 1

def ticket : Nat → Nat
  | 0 => 1
  | n + 1 => tick (ticket n)

theorem history (n : Nat) : ticket n = min (1 + n) cap := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [ticket, ih, tick]
    split <;> omega

-- MAX repeats, but every lower ticket occurs at just one index.
theorem nonreuse (i j : Nat) (same : ticket i = ticket j) (below : ticket i < cap) :
    i = j := by
  have := history i
  have := history j
  omega

def mayRetire (leaf ack lr ar : Nat) (ok : Bool) : Prop :=
  ok = true ∧ lr = ar ∧ ticket leaf < ticket ack

-- Exact characterization also permits the last pre-saturation leaf to retire.
theorem retirement (leaf ack lr ar : Nat) (ok : Bool) :
    mayRetire leaf ack lr ar ok ↔
      ok = true ∧ lr = ar ∧ leaf < ack ∧ 1 + leaf < cap := by
  unfold mayRetire
  rw [history, history]
  exact and_congr_right fun _ => and_congr_right fun _ => by omega

theorem exhausted (leaf ack lr ar : Nat) (ok : Bool) (h : cap ≤ 1 + leaf) :
    ticket leaf = cap ∧ ¬ mayRetire leaf ack lr ar ok := by
  rw [history, retirement]
  exact ⟨by omega, fun p => by have := p.2.2.2; omega⟩

end StaleTickets
