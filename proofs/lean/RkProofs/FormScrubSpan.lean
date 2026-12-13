import RkProofs.FrameScrub
import FormLang.Sys.ByteMem

/-! Run the projected allocator calls in Form byte memory. Registers other than
word base may change between calls; no intervening writes or alias changes.
The direct-map translation and native ABI are outside this theorem. -/
namespace FormScrubSpan
open FormLang Isa Sys ByteMem
abbrev Bytes := Nat → Nat

inductive Run (calls : Nat → Nat) (initial : Bytes) : Nat → Bytes → Prop where
  | empty : Run calls initial 0 initial
  | push {j : Nat} {b t : BSt} {cost} : Run calls initial j b.mem →
      b.regs 0 = calls j / 8 → BEval frameZero8 b t cost → Run calls initial (j+1) t.mem

variable {calls : Nat → Nat} {initial final : Bytes} {head count : Nat}

theorem exact_span (run : Run calls initial count final) (wf : WF initial)
    (aligned : head % 8 = 0) (trace : FrameScrub.Trace calls head count) :
    WF final ∧ ∀ x, final x = if head ≤ x ∧ x < head + count * 4096 then 0 else initial x := by
  induction run with
  | empty => exact ⟨wf, fun x => by split <;> first | rfl | omega⟩
  | @push j b t cost _ base ev ih =>
    obtain ⟨valid, prev⟩ := ih (fun k hk => trace k (by omega))
    obtain ⟨u, spec, bytes⟩ := frameZero8_spec b valid
    have eq := (ev.det spec).1
    subst u
    have addr : 8 * b.regs 0 = head + j * 4096 := by
      rw [base, trace j (by omega)]
      omega
    constructor
    · intro x
      rw [bytes]; split
      · decide
      · exact valid x
    · intro x
      rw [bytes, addr, prev]
      split <;> split <;> first | rfl | omega | (split <;> first | rfl | omega)

theorem realizable (wf : WF initial) (aligned : head % 8 = 0)
    (trace : FrameScrub.Trace calls head count) : ∃ out, Run calls initial count out := by
  induction count with
  | zero => exact ⟨_, .empty⟩
  | succ j ih =>
    have prior : FrameScrub.Trace calls head j := fun k hk => trace k (by omega)
    obtain ⟨m, run⟩ := ih prior
    let b : BSt := ⟨fun _ => calls j / 8, m⟩
    obtain ⟨t, ev, _⟩ := frameZero8_spec b (exact_span run wf aligned prior).1
    exact ⟨_, .push (b := b) run rfl ev⟩

theorem independent {other out : Bytes} (left : Run calls initial count final)
    (right : Run calls other count out) (wf : WF initial) (wo : WF other)
    (aligned : head % 8 = 0) (trace : FrameScrub.Trace calls head count)
    (x : Nat) (inside : head ≤ x ∧ x < head + count * 4096) : final x = out x := by
  rw [(exact_span left wf aligned trace).2, (exact_span right wo aligned trace).2,
      ite_eq_left inside, ite_eq_left inside]

end FormScrubSpan
