import Std

namespace LeaseOwnerTurn

/-- The mark travels with the record. Tags need not be unique or comparable. -/
structure Record (α : Type) where
  tag : α
  owner_turn : Bool

variable {α : Type}

/-- Stable scan and removal. `false` selects AP work, `true` an owner turn. -/
def takeFirst (owner : Bool) (q : List (Record α)) :=
  let eligible := fun r : Record α => r.owner_turn == owner
  (q.find? eligible, q.eraseP eligible)

def marked (q : List (Record α)) := q.filter Record.owner_turn

/-- Even an unsuccessful scan leaves the opposite class intact. -/
theorem ap_step (q : List (Record α)) :
    (takeFirst false q).1 = (q.filter fun r => !r.owner_turn).head? ∧
    (takeFirst false q).2.filter (fun r => !r.owner_turn) =
      (q.filter fun r => !r.owner_turn).tail ∧
    marked (takeFirst false q).2 = marked q := by
  unfold marked takeFirst
  induction q with
  | nil => simp
  | cons r q ih =>
    cases h : r.owner_turn <;> simp_all

theorem owner_step (q : List (Record α)) :
    (takeFirst true q).1 = (marked q).head? ∧
    marked (takeFirst true q).2 = (marked q).tail := by
  unfold marked takeFirst
  induction q with
  | nil => simp
  | cons r q ih =>
    cases h : r.owner_turn <;> simp_all

/-- No bound on arrivals: all outstanding owner turns precede every new one. -/
theorem append_fifo (q arrivals : List (Record α)) :
    marked (q ++ arrivals) = marked q ++ marked arrivals := by
  simp [marked]

theorem owner_after_append (q arrivals : List (Record α)) (first : Record α)
    (rest : List (Record α)) (pending : marked q = first :: rest) :
    (takeFirst true (q ++ arrivals)).1 = some first ∧
    marked (takeFirst true (q ++ arrivals)).2 = rest ++ marked arrivals := by
  rw [(owner_step (q ++ arrivals)).1, (owner_step (q ++ arrivals)).2, append_fifo, pending]
  exact ⟨rfl, rfl⟩

end LeaseOwnerTurn
