/- Manual arithmetic projection of mm::zero_frame, not Rust extraction.
   Trust the mask identity in mm_plan's Verus bit_vector assertion, the
   translation of u64 operations and guard, stable published heap bounds,
   and that either backend touches only the indicated direct-map page.
   No claim about ownership, mapping validity, concurrency or other reserves. -/
namespace FrameAdmission

def max64 : Nat := 18446744073709551615

def admitted (addr start stop : Nat) : Prop :=
  let page := addr - addr % 4096
  let pageEnd := min (page + 4096) max64
  addr % 4096 = 0 ∧ ¬ (start < stop ∧ page < stop ∧ start < pageEnd)

-- Saturation loses the last byte of the highest page, but no representable
-- exclusive heap endpoint can include that byte. No heap alignment assumed.
theorem exact_guard {addr start stop : Nat} (bound : stop ≤ max64) :
    admitted addr start stop ↔ addr % 4096 = 0 ∧
      (stop ≤ start ∨ stop ≤ addr ∨ addr + 4096 ≤ start) := by
  unfold admitted max64 at *
  omega

theorem byte_safe {addr start stop offset : Nat} (a : addr ≤ max64)
    (e : stop ≤ max64) (ok : admitted addr start stop) (i : offset < 4096) :
    addr + offset ≤ max64 ∧ ¬ (start ≤ addr + offset ∧ addr + offset < stop) := by
  rw [exact_guard e] at ok
  unfold max64 at *
  omega

#print axioms exact_guard
#print axioms byte_safe
end FrameAdmission
