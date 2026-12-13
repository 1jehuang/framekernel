import RkProofs.HandbackArgs

namespace ArrayNative
open FormLang FormLang.Sys FormLang.Isa FormLang.Backend.X64
open FormLang.Experiments.LeaseHandback HandbackArgs

/-- The six argument words are the only ABI inputs. RAX retains the first
    load, and other scratch homes inherit the caller's register contents. -/
def invocation (word : Nat → Nat) (t : XSt) : MSt where
  regs i := if i < 6 then word (t.r 7 + 8*i) else
    if i = 16 then word (t.r 7) else t.r ((homeO i).getD 0)
  mem a := t.m.mem (0 + 8*a - X86.KBASE)

/-- Assume successful aligned nonwrapping array reads via `word`, coherent
    occupied slot, sufficient stack and word-sized values. The modeled move
    and transfer to body offset zero follow the decoded loads. This does not
    establish physical read validity, linked control flow or synchronization. -/
theorem decision (word : Nat → Nat) (t : XSt) (ops : List (Nat × Nat))
    (decoded : SysVDisp8.decode SysVDisp8.bytes = some ops)
    (slot : Option (Nat × Nat)) (present : slot = some (word (t.r 7 + 16), word (t.r 7 + 32)))
    (sp : X86.KBASE + 48 ≤ t.r RSP)
    (args : ∀ i, i < 6 → word (t.r 7 + 8*i) < W)
    (regs : ∀ q, q < 16 → t.r q < W)
    (mw : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8*a - X86.KBASE) < W) :
    ∃ u, LeaseMigration.returnsAtRet (prepare word t ops) u ∧
      (∀ q ∈ saved, u.r q = t.r q) ∧ u.r RSP = t.r RSP ∧
      u.m.mem (t.r RSP - X86.KBASE) = t.m.mem (t.r RSP - X86.KBASE) ∧ u.df = t.df ∧
      (∀ addr, t.r RSP + 8 ≤ addr → addr < W → addr % 8 = 0 →
        u.m.mem (addr - X86.KBASE) = t.m.mem (addr - X86.KBASE)) ∧
      u.r 0 = result (invocation word t) ∧
      (u.r 0 = 1 ↔ word (t.r 7 + 8) ≠ 0 ∧ word (t.r 7) = word (t.r 7 + 8) ∧
        slot = some (word (t.r 7 + 24), word (t.r 7 + 40))) := by
  have homes := inputRegs word t ops decoded (invocation word t)
    (by intro i hi; simp [invocation, hi])
    (by intro i q h hi; simp [invocation, Nat.not_lt.mpr hi, h])
  have bounds : ∀ i q, homeO i = some q → (invocation word t).regs i < W := by
    intro i q h
    simp only [invocation, h, Option.getD_some]
    split
    · exact args _ (by assumption)
    split
    · exact args 0 (by decide)
    · apply regs
      unfold homeO at h
      split at h <;> cases h <;> decide
  have same : loads = ops := Option.some.inj (SysVDisp8.decoded.symm.trans decoded)
  subst ops
  have stack : (prepare word t loads).r RSP = t.r RSP := by simp [prepare, loads, readArg, exec1, RSP]
  have memory : (prepare word t loads).m.mem = t.m.mem := rfl
  have window : ∀ a, Win (wEnv 0 (prepare word t loads)) a → (invocation word t).mem a < W := by
    intro a ha
    apply mw
    simp only [Win, wEnv, stack] at ha ⊢
    exact ha
  obtain ⟨pc,u,n,run,ret,save,rsp,rax,ok,retWord,df,win,_⟩ := nativeDecision (invocation word t)
    (prepare word t loads) slot present (stack.symm ▸ sp) homes bounds (by intros; rw [memory]; rfl) window
  refine ⟨u, ⟨pc,n,run,ret⟩, ?_, rsp.trans stack, ?_, df, ?_, rax, ok⟩
  · intro q h
    rw [save q h]
    simp [saved] at h
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
  · rw [stack] at retWord
    exact retWord
  · intro addr above limit aligned
    have offset : 0 + 8 * (addr / 8) = addr := by omega
    have inside : Win (wEnv 0 (prepare word t loads)) (addr / 8) := by
      simp only [Win, wEnv, stack, frame, offset]
      omega
    have kept := win _ inside
    rw [offset] at kept
    exact kept
end ArrayNative
