import Std

/-! ENA LLQ address arithmetic only. Mapping and MMIO ordering are separate obligations. -/
namespace EnaLlq

def displacement (slot : Fin 256) (word : Fin 16) : Nat :=
  slot.val * 128 + word.val * 8

def high : Nat := 0xffff800000000000

/-- The entire word lies in its slot, the BAR prefix and the direct map.
Even the exclusive end of the high alias fits in 64 bits. -/
theorem word_safe (base offset : Nat) (slot : Fin 256) (word : Fin 16)
    (hb : base % 8 = 0) (ho : offset % 8 = 0)
    (hp : offset + 32768 ≤ 16777216)
    (hm : base + offset + 32768 ≤ 255 * 2^39) :
    let d := displacement slot word
    let p := base + offset + d
    slot.val * 128 ≤ d ∧ d + 8 ≤ (slot.val + 1) * 128 ∧
    d + 8 ≤ 32768 ∧ offset + d + 8 ≤ 16777216 ∧
    p % 8 = 0 ∧ p + 8 ≤ 255 * 2^39 ∧
    (high + p) % 8 = 0 ∧ high + p + 8 < 2^64 := by
  simp only [displacement, high, Nat.reducePow, Nat.reduceMul] at *
  omega

/-- Distinct indices give disjoint eight-byte intervals for any common origin,
including the physical ring start and its high alias. -/
theorem words_disjoint (origin : Nat) (s t : Fin 256) (i j : Fin 16)
    (different : s ≠ t ∨ i ≠ j) :
    let a := origin + displacement s i
    let b := origin + displacement t j
    a + 8 ≤ b ∨ b + 8 ≤ a := by
  unfold displacement
  omega

end EnaLlq
