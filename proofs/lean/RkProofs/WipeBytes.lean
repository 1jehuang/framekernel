import Std

/-! Functional model of `crates/hal/src/rng.rs::wipe_bytes`.
Assume a live exclusive writable slice, nonwrapping offsets, forward iteration
once per byte, and successful volatile stores affecting only the addressed byte.
Memory is indexed by allocation-relative offsets, extended arbitrarily beyond
its end. The final compiler fence has no byte effect. This does not verify Rust
code generation, ordering, or erasure of other copies of a secret. -/
namespace WipeBytes

abbrev Memory := Nat → UInt8

/-- The state after `count` iterations extends the previous prefix by one store. -/
def wipe (before : Memory) (start : Nat) : Nat → Memory
  | 0 => before
  | n + 1 => fun i => if i = start + n then 0 else wipe before start n i

/-- Pointwise specification, including empty slices and both boundary bytes. -/
theorem exact_range (before : Memory) (start count i : Nat) :
    wipe before start count i =
      if start ≤ i ∧ i < start + count then 0 else before i := by
  induction count with
  | zero => rw [wipe, ite_eq_right (by omega)]
  | succ n ih =>
    simp only [wipe, ih]
    repeat' split
    all_goals first | rfl | omega

theorem cleared (before : Memory) {start count i : Nat}
    (lo : start ≤ i) (hi : i < start + count) :
    wipe before start count i = 0 := by
  rw [exact_range, ite_eq_left ⟨lo, hi⟩]

theorem outside_preserved (before : Memory) {start count i : Nat}
    (outside : i < start ∨ start + count ≤ i) :
    wipe before start count i = before i := by
  rw [exact_range, ite_eq_right (by omega)]

end WipeBytes
