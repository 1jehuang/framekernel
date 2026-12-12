import Std

/-!
Kernel-side only: arithmetic of accepted AP1 measurements in `memcg_peer_probe::service`.
The victim's 16384-frame quota is an assumed bound, not proved here. This does not
establish service liveness, timing, userspace progress or behavior between samples.
-/
namespace RkProofs.PeerPressure

structure Sample where
  used : Nat
  completion : Nat

def Accepted (step previousEnd : Nat) (s : Sample) : Prop :=
  step * 4096 ≤ s.used ∧ previousEnd < s.used ∧
  s.used ≤ s.completion ∧ s.completion ≤ 16384

/-- Both readings advance strictly across requests, even if a request's two
readings coincide. -/
def Advances (a b : Sample) : Prop :=
  a.used < b.used ∧ a.completion < b.used ∧ a.completion < b.completion

theorem extendPrefix {step previousEnd : Nat} {a b : Sample}
    (ha : Accepted step previousEnd a) (hb : Accepted (step + 1) a.completion b) :
    Advances a b := by
  unfold Accepted at ha hb
  unfold Advances
  omega

/-- Every earlier completion lies below every later sample. Each prefix also
leaves enough room below the quota for the remaining strict advances. -/
theorem threeSteps {a b c : Sample} (ha : Accepted 1 0 a)
    (hb : Accepted 2 a.completion b) (hc : Accepted 3 b.completion c) :
    Advances a b ∧ Advances b c ∧ Advances a c ∧
    (4096 ≤ a.used ∧ a.completion ≤ 16382) ∧
    (8192 ≤ b.used ∧ b.completion ≤ 16383) ∧
    (12288 ≤ c.used ∧ c.completion ≤ 16384) := by
  refine ⟨extendPrefix ha hb, extendPrefix hb hc, ?_⟩
  unfold Accepted at ha hb hc
  unfold Advances
  omega

end RkProofs.PeerPressure
