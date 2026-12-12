import Std

namespace LinkedSpans

-- One executable section, offsets relative to its start. A boundary ends the
-- previous interval before the active symbol set changes. Symbol attribution
-- and completeness of the PE section list are external assumptions.
def visits (lo byte : Nat) : List Nat → Nat
  | [] => 0
  | stop :: rest => (if lo ≤ byte ∧ byte < stop then 1 else 0) + visits stop byte rest

inductive Ordered : Nat → Nat → List Nat → Prop where
  | done (n) : Ordered n n []
  | more {lo stop hi rest} : lo ≤ stop → Ordered stop hi rest → Ordered lo hi (stop :: rest)

theorem exactly_once {lo hi stops} (ord : Ordered lo hi stops) (byte : Nat) :
    visits lo byte stops = if lo ≤ byte ∧ byte < hi then 1 else 0 := by
  have bounds {a b xs} (h : Ordered a b xs) : a ≤ b := by
    induction h with
    | done => exact Nat.le_refl _
    | more le _ ih => exact Nat.le_trans le ih
  induction ord with
  | done => simp [visits]
  | more le h ih =>
    have := bounds h
    rw [visits, ih]
    split <;> split <;> split <;> omega
end LinkedSpans
