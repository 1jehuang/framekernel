import Std

/- Projection after CSV validation and independent digest checking. A plan has
unique sample IDs. Equality here covers the entire key/value pair, so erasing
one matching row models a successful dictionary pop. Not a hash or clock proof. -/
namespace RecoveryPlan

structure Row where
  sample : Nat
  source : String
  tenant : String
  commit : String
  bytes : Nat
  digest : String
  deriving DecidableEq

def accepts : List Row → List Row → Prop
  | pending, [] => pending = []
  | pending, r :: rs => r ∈ pending ∧ accepts (pending.erase r) rs

theorem exact (pending rows : List Row) : accepts pending rows ↔ pending.Perm rows := by
  induction rows generalizing pending with
  | nil => simp [accepts]
  | cons r rs ih =>
    rw [accepts, ih]
    constructor
    · rintro ⟨mem, perm⟩
      exact (List.perm_cons_erase mem).trans (.cons r perm)
    · intro perm
      have mem : r ∈ pending := perm.mem_iff.mpr (by simp)
      exact ⟨mem, ((List.perm_cons_erase mem).symm.trans perm).cons_inv⟩

theorem once (pending rows : List Row) (ids : (pending.map Row.sample).Nodup)
    (ok : accepts pending rows) : (rows.map Row.sample).Nodup :=
  (((exact pending rows).mp ok).map Row.sample).nodup_iff.mp ids

end RecoveryPlan
#print axioms RecoveryPlan.exact
#print axioms RecoveryPlan.once
