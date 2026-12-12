import Std

namespace PipeTransfer

-- Successful operations on one endpoint lineage. Slots abstract (table, fd).
-- Assume immutable pipe metadata and a strong reference captured at lookup,
-- including while SCM_RIGHTS is queued. No Rust refinement or liveness claim.
structure Pipe where
  identity : Nat
  serial : Nat

abbrev Table := Nat → Option Pipe

def bind (t : Table) (fd : Nat) (value : Option Pipe) : Table :=
  fun k => if k = fd then value else t k

inductive Hop where
  | copy (dst : Nat)
  | scm (dst : Nat) (atReceive : Table)

-- The receiver's entire table may have changed since send, even at src.
def step (t : Table) (src : Nat) : Hop → Table × Nat
  | .copy dst => (bind t dst (t src), dst)
  | .scm dst receiver => (bind receiver dst (t src), dst)

def follow (t : Table) (src : Nat) : List Hop → Option Pipe
  | [] => t src
  | h :: hs =>
    let next := step t src h
    follow next.1 next.2 hs

theorem preserve (t : Table) (src : Nat) (hs : List Hop) :
    follow t src hs = t src := by
  induction hs generalizing t src with
  | nil => rfl
  | cons h hs ih =>
    rw [follow, ih]
    cases h <;> simp [step, bind]

theorem stale {t : Table} {src floor : Nat} {p q : Pipe} (hs : List Hop)
    (original : t src = some p) (old : p.serial < floor)
    (alias : follow t src hs = some q) : ¬ floor ≤ q.serial := by
  rw [preserve, original] at alias
  cases Option.some.inj alias
  exact Nat.not_le_of_lt old

-- Rebind the sender's slot before receiving back into the same table.
-- If dst = src, receive overwrites the replacement with the captured pipe.
theorem reuse {t : Table} {src : Nat} {p : Pipe} (replacement : Pipe)
    (dst : Nat) (hs : List Hop) (captured : t src = some p) :
    let later := bind t src (some replacement)
    later src = some replacement ∧ follow t src (.scm dst later :: hs) = some p := by
  simp [preserve, captured, bind]

end PipeTransfer
