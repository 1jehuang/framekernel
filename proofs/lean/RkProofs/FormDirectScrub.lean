import RkProofs.FormScrubSpan
import RkProofs.FrameAdmission

/-! Address projection of phys::p2v with a stable boot or high offset. This
assumes the direct mapping exists, with writable exclusive storage; the
memory here is indexed by virtual address, not physical alias classes. -/
namespace FormDirectScrub
open FormScrubSpan FrameAdmission FormLang.Sys.ByteMem

def high : Nat := 0xffff800000000000
def scratch : Nat := 0xffffff8000000000
def translate (offset pa : Nat) := (pa + offset) % 2^64

theorem protected_span {calls head count} (trace : FrameScrub.Trace calls head count)
    (offset start stop : Nat) (phase : offset = 0 ∨ offset = high)
    (fit : high + head + count * 4096 ≤ scratch) (aligned : head % 4096 = 0)
    (limit : stop ≤ max64) (apart : stop ≤ start ∨ stop ≤ head ∨ head + count * 4096 ≤ start)
    (initial : Bytes) (wf : WF initial) :
    let virtual := fun j => translate offset (calls j)
    (∀ j, j < count → admitted (calls j) start stop) ∧
    (∃ out, Run virtual initial count out) ∧
    ∀ out, Run virtual initial count out →
      (∀ x, head ≤ x → x < head + count * 4096 → out (translate offset x) = 0) ∧
      (∀ x, start ≤ x → x < stop → high + x < scratch →
        out (translate offset x) = initial (translate offset x)) := by
  intro virtual
  have nowrap (x : Nat) (ok : high + x < scratch) : translate offset x = offset + x := by
    unfold translate
    rw [Nat.mod_eq_of_lt (by unfold high scratch at *; omega), Nat.add_comm]
  have vt : FrameScrub.Trace virtual (offset + head) count := by
    intro j hj
    unfold virtual
    rw [trace j hj, nowrap _ (by omega), Nat.add_assoc]
  have word : (offset + head) % 8 = 0 := by unfold high at phase; omega
  refine ⟨?_, realizable wf word vt, ?_⟩
  · intro j hj
    rw [exact_guard limit, trace j hj]
    omega
  · intro out run
    have bytes := (exact_span run wf word vt).2
    constructor
    · intro x lo hi
      rw [bytes, nowrap _ (by omega), ite_eq_left (by omega)]
    · intro x lo hi ok
      rw [bytes, ite_eq_right (by rw [nowrap x ok]; omega)]

end FormDirectScrub
