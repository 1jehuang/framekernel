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

namespace LeaseOwnerTurn
variable {α : Type}

/-- A serialized projection, not a bound on ticks or lock acquisition. A failed
    try-lock stutters. The old active thread requeues without an owner mark. -/
inductive Event (α : Type) where
  | arrival (batch : List (Record α))
  | ap
  | rotate (active : α)
  | busy

def opportunities : List (Event α) → Nat
  | [] => 0
  | .rotate _ :: es => opportunities es + 1
  | _ :: es => opportunities es

def dispatched (q : List (Record α)) : List (Event α) → List (Record α)
  | [] => []
  | .arrival batch :: es => dispatched (q ++ batch) es
  | .ap :: es => dispatched (takeFirst false q).2 es
  | .busy :: es => dispatched q es
  | .rotate active :: es =>
    match (takeFirst true q).1 with
    | none => dispatched q es
    | some r => r :: dispatched ((takeFirst true q).2 ++ [⟨active, false⟩]) es

/-- With k owner opportunities, the first k pending marks dispatch in order,
    regardless of intervening AP removals, lock misses and arrivals. Assumes
    no other edits to the pending queue (e.g. exit or snapshot replacement). -/
theorem serve_prefix (q pending rest : List (Record α)) (es : List (Event α))
    (start : marked q = pending ++ rest) (enough : pending.length ≤ opportunities es) :
    (dispatched q es).take pending.length = pending := by
  induction es generalizing q pending rest with
  | nil => simp [opportunities] at enough; simp [enough]
  | cons e es ih =>
    cases e with
    | busy => exact ih q pending rest start enough
    | arrival batch =>
      apply ih (q ++ batch) pending (rest ++ marked batch) _ enough
      rw [append_fifo, start, List.append_assoc]
    | ap => exact ih _ pending rest ((ap_step q).2.2.trans start) enough
    | rotate active =>
      cases pending with
      | nil => simp
      | cons r rs =>
        have h := owner_step q
        simp only [start, List.cons_append, List.head?_cons, List.tail_cons] at h
        simp only [dispatched, h.1, List.length_cons, List.take_succ_cons, List.cons.injEq, true_and]
        apply ih _ rs rest
        · rw [append_fifo, h.2]; simp [marked]
        · simpa [opportunities] using enough
end LeaseOwnerTurn
