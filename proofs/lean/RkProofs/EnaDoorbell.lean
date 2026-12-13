import Std

namespace EnaDoorbell

/-- 0 TX SQ, 1 RX SQ, 2 TX CQ head, 3 RX CQ head, 4 TX unmask, 5 RX unmask. -/
abbrev Role := Fin 6
abbrev Layout := Role → Nat

/-- Check each unordered pair once. Zero denotes a disabled optional register. -/
def Valid (off : Layout) : Prop :=
  (∀ i : Role, i.val < 2 → off i ≠ 0) ∧
  (∀ i, off i % 4 = 0) ∧
  (∀ i j : Role, i.val < j.val → i.val < 4 → off i ≠ 0 → off j ≠ 0 → off i ≠ off j)

/-- The half-open four-byte ranges cannot overlap unless both roles are unmask. -/
theorem byte_ranges_disjoint {off : Layout} (valid : Valid off) (i j : Role)
    (distinct : i ≠ j) (hi : off i ≠ 0) (hj : off j ≠ 0) :
    off i + 4 ≤ off j ∨ off j + 4 ≤ off i ∨ (4 ≤ i.val ∧ 4 ≤ j.val) := by
  obtain ⟨_, aligned, check⟩ := valid
  have ai := aligned i
  have aj := aligned j
  by_cases shared : 4 ≤ i.val ∧ 4 ≤ j.val
  · exact Or.inr (Or.inr shared)
  have different : i.val ≠ j.val := fun h => distinct (Fin.ext h)
  have unequal : off i ≠ off j := by
    by_cases lt : i.val < j.val
    · exact check i j lt (by omega) hi hj
    · exact Ne.symm (check j i (by omega) (by omega) hj hi)
  omega

end EnaDoorbell
