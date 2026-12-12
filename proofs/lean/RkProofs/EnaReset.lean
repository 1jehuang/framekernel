/-! Observation model of `Ena::drop` in `crates/hal/src/ena.rs`.
The two lists supply successive RESET_IN_PROGRESS bits after asserting and
clearing RESET respectively. Clearing occurs even on start timeout. Each
`poll_status` gets fresh fuel (200000 in Rust). Each list models only
the valid prefix before the first invalid read (u32::MAX) in its phase.
Exhaustion without a match fails closed.

Assumptions for interpreting these decisions as safe retirement: submission
is closed, ordered MMIO reads reflect this reset, acknowledgment invalidates
outstanding descriptors (H1), and `retire_reclaims` gates release callbacks
exactly on acknowledgment. Pin state must be accurate and revocation must
mean completed IOMMU invalidation for this frame. This is a hand model, not
a proof of Rust correspondence, hardware behavior or eventual progress. -/
namespace EnaReset

def poll (want : Bool) : Nat → List Bool → Bool
  | 0, _ => false
  | _ + 1, [] => false
  | n + 1, b :: bs => if b == want then true else poll want n bs

theorem poll_iff (want : Bool) (n : Nat) (xs : List Bool) :
    poll want n xs = true ↔ want ∈ xs.take n := by
  induction n generalizing xs with
  | zero => simp [poll]
  | succ n ih =>
    cases xs with
    | nil => simp [poll]
    | cons b bs =>
      by_cases h : b = want
      · simp [poll, h]
      · simp [poll, h, Ne.symm h, ih]

variable (n : Nat) (start finish : List Bool)

/-- Permission to invoke release callbacks, not permission to reuse a frame. -/
def releaseQueues : Bool :=
  poll true n start && poll false n finish

theorem reset_iff : releaseQueues n start finish = true ↔
    true ∈ start.take n ∧ false ∈ finish.take n := by
  simp [releaseQueues, poll_iff]

theorem failed_start (h : true ∉ start.take n) : releaseQueues n start finish = false := by
  simp [← Bool.not_eq_true, reset_iff, h]

theorem failed_end (h : false ∉ finish.take n) : releaseQueues n start finish = false := by
  simp [← Bool.not_eq_true, reset_iff, h]

variable (pinned revoked : Bool)

/-- `release_frame` attempts `unmap_dma` only when pinned. -/
def reuse : Bool :=
  releaseQueues n start finish && (!pinned || (pinned && revoked))

theorem reuse_iff : reuse n start finish pinned revoked = true ↔
    (true ∈ start.take n ∧ false ∈ finish.take n) ∧ (pinned = false ∨ revoked = true) := by
  cases pinned <;> simp [reuse, reset_iff]

end EnaReset
