import Std

/-! MSI-X table-relative byte ranges only. Physical base alignment, address
    overflow, MMIO ordering and correspondence to driver code are not modeled. -/
namespace MsixLayout

def offset (v i : Nat) : Nat := 16 * v + 4 * i

/-- Selected dwords, independent of write order or repeated control writes. -/
def writes (n v i : Nat) : Prop :=
  v < n ∧ if v < 2 then i < 4 else i = 3

variable {n v i w j : Nat}

theorem active_fields (h : v = 0 ∨ v = 1) :
    writes n v i ↔ v < n ∧ i < 4 := by
  simp [writes, show v < 2 by omega]

theorem unused_fields (h : 2 ≤ v) :
    writes n v i ↔ v < n ∧ i = 3 := by
  simp [writes, Nat.not_lt.mpr h]

theorem write_inside (h : writes n v i) :
    16 * v ≤ offset v i ∧ offset v i + 4 ≤ 16 * (v + 1) ∧
    offset v i + 4 ≤ 16 * n := by
  unfold writes at h
  unfold offset
  split at h <;> omega

theorem aligned (v i : Nat) : offset v i % 4 = 0 := by
  unfold offset
  omega

/-- Half-open four-byte intervals for distinct fields cannot overlap. -/
theorem fields_disjoint (hi : i < 4) (hj : j < 4) (hne : v ≠ w ∨ i ≠ j) :
    offset v i + 4 ≤ offset w j ∨ offset w j + 4 ≤ offset v i := by
  unfold offset
  omega

/-- Even across vectors, unused control writes miss every route dword. -/
theorem unused_misses_routes (h : writes n v i) (hu : 2 ≤ v) (hj : j < 3) (w : Nat) :
    offset v i + 4 ≤ offset w j ∨ offset w j + 4 ≤ offset v i := by
  have hi := ((unused_fields hu).mp h).2
  exact fields_disjoint (by omega) (by omega) (Or.inr (by omega))

end MsixLayout
