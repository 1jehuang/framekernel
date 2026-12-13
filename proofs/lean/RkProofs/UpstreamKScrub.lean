import FormLang.Sys.KScrub

/-! Model of a private `frame_scrub::scrub_span` allocation as one Form scrub.
A physical frame number names 4096 bytes, with eight bytes per Form word.
Applying this to HAL requires a valid nonwrapping direct map, exclusive access
(including no stale translations or DMA), and equivalent zero stores before
publication. This does not verify Rust, native code or hardware timing. -/
namespace UpstreamKScrub
open FormLang FormLang.Isa FormLang.Sys FormLang.Sys.KScrub

structure SpanArgs (s : MSt) (first count : Nat) : Prop where
  base : s.regs 0 = first * 512
  words : s.regs 1 = count * 512

/-- The compiled Form ISA clears every word containing an allocated byte,
including the last byte of the last frame, and preserves all other words. -/
theorem scrub_frames (s : MSt) (first count : Nat) (args : SpanArgs s first count) :
    ∃ t, Steps (compile (gen scrub)) 0 s (compile (gen scrub)).length t
        (scrubCost (s.regs 1)) ∧
      ∀ b : Nat, t.mem (b / 8) =
        if first * 4096 ≤ b ∧ b < (first + count) * 4096 then 0 else s.mem (b / 8) := by
  obtain ⟨t, run, cleared, _⟩ := scrub_isa s
  refine ⟨t, run, ?_⟩
  intro b
  rw [cleared, args.base, args.words]
  split <;> split <;> first | rfl | omega

/-- If histories agree on every other frame, any next tenant program with
fresh common registers has identical outcomes and Form costs after reuse. -/
theorem tenant_reuse {a b x y : MSt} {c d : Cost Res} {first count : Nat}
    (aa : SpanArgs a first count) (ab : SpanArgs b first count)
    (ha : Eval (gen scrub) a x c) (hb : Eval (gen scrub) b y d)
    (other : ∀ j, j / 512 < first ∨ first + count ≤ j / 512 → a.mem j = b.mem j) :
    c = d ∧ x.mem = y.mem ∧ ∀ (next : Sys Unit) regs t cost,
      Eval (gen next) ⟨regs, x.mem⟩ t cost ↔ Eval (gen next) ⟨regs, y.mem⟩ t cost := by
  apply reuse ha hb (aa.base.trans ab.base.symm) (aa.words.trans ab.words.symm)
  intro j hj
  rw [aa.base, aa.words] at hj
  exact other j (by omega)

end UpstreamKScrub
