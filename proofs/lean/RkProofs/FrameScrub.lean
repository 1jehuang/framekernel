/- Byte interpretation of the frame_scrub::scrub_span Verus postcondition.
   A call is assumed to write all 4096 bytes of its page and no other bytes.
   This is not a proof of direct-map validity or the hardware store. -/
namespace FrameScrub

def Trace (calls : Nat → Nat) (head count : Nat) : Prop :=
  ∀ j, j < count → calls j = head + j * 4096

def Covers (calls : Nat → Nat) (j b : Nat) : Prop :=
  calls j ≤ b ∧ b < calls j + 4096

-- Exactly one call covers each issued byte, even for initially zero pages.
theorem unique_cover {calls head count} (t : Trace calls head count) (b : Nat)
    (lo : head ≤ b) (hi : b < head + count * 4096) :
    ∃ j, j < count ∧ Covers calls j b ∧ ∀ k, k < count → Covers calls k b → k = j := by
  let j := (b - head) / 4096
  have hj : j < count := by omega
  refine ⟨j, hj, ?_, ?_⟩
  · unfold Covers
    rw [t j hj]
    omega
  · intro k hk cover
    unfold Covers at cover
    rw [t k hk] at cover
    omega

-- Every addressed byte is inside the allocation and fits in the physical
-- address word under the same end bound as the production loop.
theorem confined {calls head count} (t : Trace calls head count)
    (endBound : head + count * 4096 ≤ 2^64 - 1)
    {j b : Nat} (hj : j < count) (hit : Covers calls j b) :
    head ≤ b ∧ b < head + count * 4096 ∧ b < 2^64 := by
  unfold Covers at hit
  rw [t j hj] at hit
  omega

end FrameScrub
