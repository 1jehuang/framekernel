/-! Model of rootset_plan::may_hold for a fixed observation trace. `seen`
means some slot read matched, not that all slots formed an atomic snapshot.
The coverage premise is a protocol obligation, not a hardware theorem. -/
namespace TlbTargets

def selected (overflow seen : Bool) : Bool := overflow || seen

/-- Among policies that never miss a possible holder, this is pointwise
minimal when either positive observation permits a real holder. -/
theorem minimal (policy : Bool → Bool → Bool)
    (safe : ∀ o s : Bool, ∀ cached : Bool,
      (cached = true → o = true ∨ s = true) → cached = true → policy o s = true)
    (o s : Bool) (h : selected o s = true) : policy o s = true := by
  apply safe o s true _ rfl
  intro _
  simpa [selected] using h

/-- An overflow observation cannot distinguish an empty cache from a holder.
No observation-only policy is both complete and free of redundant targets
for all cache states consistent with those observations. -/
theorem exact_impossible : ¬ ∃ policy : Bool → Bool → Bool,
    ∀ o s cached, (cached = true → o = true ∨ s = true) → policy o s = cached := by
  rintro ⟨p, exactFor⟩
  have empty := exactFor true false false (by simp)
  have full := exactFor true false true (by simp)
  simp [empty] at full

end TlbTargets
