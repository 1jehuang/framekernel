import FormLang.Backend.X64Abi

/- Backport of Form's register-result theorem until the next dependency pin. -/
namespace FormLang.Backend.X64
open Isa

theorem wrapper_result {C : List Instr} {base : Nat} {Fc : List XInstr}
    (hF : fnCode C base = .ok Fc) {t0 : XSt} (hsp : X86.KBASE + 48 ≤ t0.r RSP)
    {s s' : MSt} {c : Cost Res} {n : Nat} (h : SRun C (wEnv base t0) 0 s C.length s' c n)
    (hreg : ∀ r q, homeO r = some q → t0.r q = s.regs r)
    (hword : ∀ r q, homeO r = some q → s.regs r < W)
    (hmem : ∀ a, Win (wEnv base t0) a → t0.m.mem (base + 8 * a - X86.KBASE) = s.mem a)
    (hmword : ∀ a, Win (wEnv base t0) a → s.mem a < W) :
    Steps C 0 s C.length s' c ∧
    ∃ t1, XSteps Fc 0 t0 (7 + start C C.length + 6) t1 (7 + n + 6) ∧
      fetchX Fc (7 + start C C.length + 6) = some .ret ∧
      (∀ q ∈ saved, t1.r q = t0.r q) ∧ t1.r RSP = t0.r RSP ∧
      t1.m.mem (t0.r RSP - X86.KBASE) = t0.m.mem (t0.r RSP - X86.KBASE) ∧ t1.df = t0.df ∧
      t1.r 0 = s'.regs 16 ∧
      (∀ a, Win (wEnv base t0) a → t1.m.mem (base + 8 * a - X86.KBASE) = s'.mem a) := by
  obtain ⟨hbase, P, hP, rfl⟩ := fnCode_ok hF
  generalize hsp' : t0.r RSP = sp at hsp
  -- prologue
  have hsv : ∀ r ∈ saved, r ≠ RSP := by decide
  obtain ⟨u1, u2, u3⟩ := pushes saved t0 hsv (by simp [saved]; omega)
  have hl6 : saved.length = 6 := rfl
  simp only [hl6, hsp'] at u1 u2 u3
  have hsp4 : t0.r 4 = sp := hsp'
  have htp : execL (pro base) t0 = (execL (saved.map .push) t0).set GP base := by
    simp only [pro, execL_append]; rfl
  have hR0 : Rel (wEnv base t0) s (execL (pro base) t0) := by
    rw [htp]
    refine ⟨?_, ?_, ?_, hword, ?_, hmword, fun _ _ => by simp only [wEnv]; rw [htp]⟩
    · simp [wEnv]
    · simp [wEnv, GP, RSP, u1, hsp4]
    · intro r q hr
      obtain ⟨_, q4, _, _, q15⟩ := homeO_ne hr
      simp [q15, u1, q4, hreg r q hr]
    · intro a ha
      obtain ⟨k1, k2, k3⟩ := ha
      simp only [wEnv, frame, hsp'] at k1 k2 k3 ⊢
      simp only [set_mem]
      rw [u3 _ (by omega), hmem a ⟨k1, k2, by simp [wEnv, frame, hsp']; omega⟩]
  have hpl : (pro base).length = 7 := rfl
  have r0 : XSteps (pro base ++ P) 0 t0 7 (execL (pro base) t0) 7 := by
    have := run_seq (pro base ++ P) P (pro base) [] t0 (by simp)
      (by intro i hi; simp [pro, saved] at hi; rcases hi with rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> rfl)
    simpa [hpl] using this
  -- body
  obtain ⟨t1, r1, R1, -⟩ := sim hP h (execL (pro base) t0) (by omega) (by omega) hR0
  have r1' := r1.shift (pro base)
  simp only [hpl, Int.toNat_zero, start, List.take_zero, List.map_nil, List.sum_nil] at r1'
  -- epilogue
  obtain ⟨pre, hPe, hpre⟩ := sim_end hP
  have hlay : pro base ++ P = (pro base ++ pre) ++ epi ++ [.ret] := by simp [hPe]
  have r2 := run_seq (pro base ++ P) [.ret] epi (pro base ++ pre) t1 hlay (by decide)
  have e2 : ((pro base ++ pre).length : Int) = 7 + (start C C.length : Nat) := by
    simp [hpl, hpre]
  rw [e2] at r2
  have hepi : epi.length = 6 := rfl
  have r1rsp : t1.r RSP = sp - 48 := by rw [R1.rsp]; simp only [wEnv]; rw [hsp']
  obtain ⟨p1, p2, p3, p4⟩ := pops [15, 14, 13, 12, 5, 3] t1 (by decide) (by decide)
    (by rw [r1rsp]; omega)
  have hfr : ∀ p, frame sp p → t1.m.mem p = (execL (saved.map .push) t0).m.mem p := by
    intro p hp; have := R1.frame p (by simp only [wEnv]; rw [hsp']; exact hp)
    rw [this]; show (execL (pro base) t0).m.mem p = _; rw [htp]; rfl
  refine ⟨h.toSteps, execL epi t1, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · have := r0.trans (r1'.trans r2)
    rw [hepi] at this
    simpa [Int.add_assoc, Nat.add_assoc] using this
  · rw [hlay]; unfold fetchX
    rw [if_pos (by omega), show (7 + (start C C.length : Int) + 6).toNat =
      (pro base ++ pre ++ epi).length by simp [hpl, hpre, hepi]; omega]
    simp
  · intro q hq
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hq
    have small : i < 6 := hi
    have j : 5 - i < saved.reverse.length := by change 5 - i < 6; omega
    have rev : saved.reverse[5 - i]'j = saved[i]'hi := by
      rw [List.getElem_reverse]
      exact getElem_congr rfl (by change 6 - 1 - (5 - i) = i; omega) _
    have read : (execL epi t1).r (saved.reverse[5 - i]'j) =
        t1.m.mem (t1.r RSP + 8 * (5 - i) - X86.KBASE) := p2 (5 - i) j
    rw [rev, r1rsp, hfr _ (by unfold frame; omega)] at read
    refine read.trans ?_
    exact (congrArg (execL (saved.map .push) t0).m.mem (by omega :
      sp - 48 + 8 * (5 - i) - X86.KBASE = sp - 8 * (i + 1) - X86.KBASE)).trans (u2 i hi)
  · show (execL ([15, 14, 13, 12, 5, 3].map .pop) t1).r RSP = _
    rw [p1, r1rsp]; simp; omega
  · show (execL ([15, 14, 13, 12, 5, 3].map .pop) t1).m.mem _ = _
    rw [p4, hfr _ (by simp [frame]; omega), u3 _ (by omega)]
  · rw [execL_df, r1.df, htp]; simp [execL_df]
  · show (execL ([15, 14, 13, 12, 5, 3].map .pop) t1).r 0 = _
    rw [p3 0 (by decide) (by decide)]
    exact R1.reg 16 0 rfl
  · intro a ha
    show (execL ([15, 14, 13, 12, 5, 3].map .pop) t1).m.mem _ = _
    rw [p4]; exact R1.mem a ha

end FormLang.Backend.X64
